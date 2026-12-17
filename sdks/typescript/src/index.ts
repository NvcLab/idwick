export {
  IdwickClient,
  MAX_INTERNAL_BATCH_SIZE,
  type ApiProblem,
  type IdwickClientOptions,
  type InternalPublicUserDto,
  type InternalTelegramMiniAppRequest,
  type InternalTelegramMiniAppResponse,
  type InternalUsersBatchRequest,
  type InternalUsersBatchResponse,
  type LinkedIdentityDto,
  type ProfileResponse,
  type UiConfigResponse,
} from './client.js'
export {
  IdwickApiError,
  IdwickConfigError,
  IdwickError,
  IdwickTokenError,
  type IdwickTokenErrorCode,
} from './errors.js'
export type { components, operations, paths } from './generated/openapi.js'
export { JwksCache, type FetchLike, type GetKeySetOptions, type JwksCacheOptions } from './jwks.js'
export {
  verifyAccessToken,
  verifyIdToken,
  type AccessTokenClaims,
  type IdTokenClaims,
  type VerifyIdTokenOptions,
  type VerifyTokenOptions,
} from './jwt.js'
export {
  base64UrlEncode,
  buildAuthorizationUrl,
  computePkceChallengeS256,
  exchangeAuthorizationCode,
  fetchDiscovery,
  fetchUserInfo,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
  generateRandomUrlSafe,
  type BuildAuthorizationUrlParams,
  type DiscoveryDocument,
  type ExchangeAuthorizationCodeParams,
  type OidcHttpOptions,
  type PkcePair,
  type TokenResponse,
  type UserInfoResponse,
} from './oidc.js'
