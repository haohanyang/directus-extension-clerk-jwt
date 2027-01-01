import { InvalidCredentialsError, InvalidTokenError, ServiceUnavailableError, TokenExpiredError } from '@directus/errors';
import { defineHook } from '@directus/extensions-sdk';
import type { Accountability } from '@directus/types';
import type { Knex } from 'knex';
import { fetchGlobalAccess, fetchRolesTree } from '@directus/utils/node';
import jwt from 'jsonwebtoken';
import jwksClient from 'jwks-rsa';

/**
 * Accepts Clerk session tokens (RS256 JWTs) as Bearer tokens and maps them to an existing,
 * active Directus user. Directus-issued tokens and static tokens are left to Directus' default
 * flow.
 *
 * Clerk session tokens have no `aud` claim. Instead, `azp` holds the Origin of the request that
 * created the token, and is left out when there was no Origin, as with native apps. A token
 * with an `azp` must name one of CLERK_AUTHORIZED_PARTIES.
 *
 * It also accepts OpenID Connect ID tokens from Clerk's OAuth applications, which the web app
 * gets through the authorization code flow. They have an `aud` claim with the application's
 * client ID, which must be one of CLERK_OAUTH_CLIENT_IDS, so that ID tokens issued to other
 * applications of the same instance are rejected. OAuth access tokens are rejected, as they
 * have no email.
 *
 * Env:
 *   CLERK_ISSUER              comma-separated Frontend API URLs of the accepted Clerk instances,
 *                             e.g. https://clerk.example.com,https://example.clerk.accounts.dev
 *                             (no trailing slash). Each one's keys are read from
 *                             <issuer>/.well-known/jwks.json.
 *   CLERK_AUTHORIZED_PARTIES  comma-separated origins allowed in `azp`, e.g.
 *                             http://localhost:8081,https://app.example.com
 *   CLERK_OAUTH_CLIENT_IDS    comma-separated client IDs of the OAuth applications whose ID
 *                             tokens are accepted. Tokens with an `aud` claim are rejected when
 *                             it is empty.
 *   CLERK_IDENTIFIER_CLAIM   claim matched against directus_users.external_identifier
 *                             (default "email"). Clerk only adds it when the session token is
 *                             customized with {"email": "{{user.primary_email_address}}"}, which
 *                             matches AUTH_CLERK_IDENTIFIER_KEY=email of the Studio provider.
 */
export default defineHook(({ filter }, { env, logger }) => {
	const list = (value: unknown) =>
		String(value ?? '')
			.split(',')
			.map((item) => item.trim())
			.filter(Boolean);
	const issuers = list(env['CLERK_ISSUER']);
	const authorizedParties = list(env['CLERK_AUTHORIZED_PARTIES']);
	const oauthClientIds = list(env['CLERK_OAUTH_CLIENT_IDS']);
	const identifierClaim = (env['CLERK_IDENTIFIER_CLAIM'] as string | undefined) ?? 'email';

	if (issuers.length === 0) {
		logger.warn('clerk-jwt: CLERK_ISSUER is not set, hook is disabled');
		return;
	}

	if (authorizedParties.length === 0) {
		logger.warn('clerk-jwt: CLERK_AUTHORIZED_PARTIES is not set, tokens with an azp claim are rejected');
	}

	// Each Clerk instance signs with its own keys.
	const clients = new Map(
		issuers.map((issuer) => [
			issuer,
			jwksClient({
				jwksUri: `${issuer}/.well-known/jwks.json`,
				cache: true,
				cacheMaxAge: 60 * 60 * 1000,
				rateLimit: true,
			}),
		]),
	);

	/**
	 * The accountability of the Directus user that a Clerk token belongs to, or undefined if
	 * the token is not one of ours, so that Directus handles it. Throws for a bad Clerk token.
	 */
	async function accountabilityFor(
		token: string,
		defaultAccountability: Accountability,
		database: Knex,
	): Promise<Accountability | undefined> {
		const decoded = jwt.decode(token, { complete: true });

		// Not a JWT (e.g. a static token), let Directus handle it.
		if (!decoded || typeof decoded.payload === 'string') return undefined;

		// Only handle tokens that claim to come from one of our Clerk instances. This also skips
		// Directus-issued tokens, whose issuer is "directus".
		const issuer = decoded.payload.iss;
		const client = issuer ? clients.get(issuer) : undefined;
		if (!issuer || !client) return undefined;

		const kid = decoded.header.kid;
		if (!kid) throw new InvalidTokenError();

		// OAuth access tokens identify the user only by ID.
		if (decoded.header.typ === 'at+jwt') throw new InvalidTokenError();

		let secret: string;

		try {
			secret = (await client.getSigningKey(kid)).getPublicKey();
		} catch (error) {
			logger.error(error);
			throw new InvalidCredentialsError();
		}

		let payload: jwt.JwtPayload;

		try {
			// Session tokens live for about a minute, so allow a little clock skew.
			const verified = jwt.verify(token, secret, { issuer, algorithms: ['RS256'], clockTolerance: 5 });
			if (typeof verified === 'string') throw new InvalidTokenError();
			payload = verified;
		} catch (error) {
			if (error instanceof jwt.TokenExpiredError) throw new TokenExpiredError();
			if (error instanceof jwt.JsonWebTokenError) throw new InvalidTokenError();
			if (error instanceof InvalidTokenError) throw error;
			throw new ServiceUnavailableError({ service: 'jwt', reason: "Couldn't verify token." });
		}

		// Clerk leaves `azp` out when the request had no Origin, as from a native app.
		if (payload['azp'] !== undefined && !authorizedParties.includes(String(payload['azp']))) {
			throw new InvalidTokenError();
		}

		// Only ID tokens have an audience: the OAuth application that they were issued to.
		if (payload.aud !== undefined) {
			const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
			if (!audiences.some((audience) => oauthClientIds.includes(audience))) {
				throw new InvalidTokenError();
			}
		}

		const identifier = payload[identifierClaim];
		if (typeof identifier !== 'string' || identifier.length === 0) throw new InvalidCredentialsError();

		const user = await database
			.select('id', 'role')
			.from('directus_users')
			.where({ external_identifier: identifier, status: 'active' })
			.first();

		if (!user) throw new InvalidCredentialsError();

		const accountability = Object.assign({}, defaultAccountability) as Accountability;

		accountability.user = user.id;
		accountability.role = user.role;
		accountability.roles = await fetchRolesTree(user.role, { knex: database });

		const { admin, app } = await fetchGlobalAccess(accountability, { knex: database });

		accountability.admin = admin;
		accountability.app = app;

		return accountability;
	}

	// REST and GraphQL requests.
	filter('authenticate', async (defaultAccountability, meta, { database }) => {
		const token = (meta as { req?: { token?: string } }).req?.token;

		// No token: Directus continues as public or with its cookie/session flow.
		if (!token) return;

		return accountabilityFor(token, defaultAccountability as Accountability, database);
	});

	// The auth message of a WebSocket (realtime) connection. Directus turns any error into
	// AUTH_FAILED, and uses its own checks if the accountability comes back unchanged.
	filter('websocket.authenticate', async (defaultAccountability, meta, { database }) => {
		const token = (meta as { message?: { access_token?: unknown } }).message?.access_token;

		if (typeof token !== 'string' || token.length === 0) return defaultAccountability;

		return (
			(await accountabilityFor(token, defaultAccountability as Accountability, database)) ??
			defaultAccountability
		);
	});
});
