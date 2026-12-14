import {DomainError} from '@common/errors/domain-error';
import {ERROR_CODES} from '@common/errors/error-codes';

export class UserAlreadyVerifiedError extends DomainError {
  constructor() {
    super('User is already verified', ERROR_CODES.USER_ALREADY_VERIFIED, 409);
  }
}
