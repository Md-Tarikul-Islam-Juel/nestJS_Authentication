import {DomainError} from '../../../../common/errors/domain-error';
import {ERROR_CODES} from '../../../../common/errors/error-codes';

/** Presented token is missing its session claims or no longer matches the allowlist (revoked/reused). */
export class InvalidTokenError extends DomainError {
  constructor() {
    super('Invalid token', ERROR_CODES.INVALID_TOKEN, 401);
  }
}
