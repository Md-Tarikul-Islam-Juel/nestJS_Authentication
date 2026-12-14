import {DomainError} from '@common/errors/domain-error';
import {ERROR_CODES} from '@common/errors/error-codes';

/** Message never includes the email: it is returned to clients and written to logs. */
export class UserNotFoundError extends DomainError {
  constructor() {
    super('User not found', ERROR_CODES.USER_NOT_FOUND, 404);
  }
}
