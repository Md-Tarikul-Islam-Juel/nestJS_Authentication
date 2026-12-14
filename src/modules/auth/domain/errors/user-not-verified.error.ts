import {DomainError} from '@common/errors/domain-error';
import {ERROR_CODES} from '@common/errors/error-codes';

/** Message never includes the email: it is returned to clients and written to logs. */
export class UserNotVerifiedError extends DomainError {
  constructor() {
    super('User is not verified', ERROR_CODES.USER_NOT_VERIFIED, 403);
  }
}
