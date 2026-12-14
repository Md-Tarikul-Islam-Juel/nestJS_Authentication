import {DomainError} from '@common/errors/domain-error';
import {ERROR_CODES} from '@common/errors/error-codes';

/** Message never includes the email: it is returned to clients and written to logs. */
export class EmailAlreadyExistsError extends DomainError {
  constructor() {
    super('Email is already registered', ERROR_CODES.EMAIL_ALREADY_EXISTS, 409);
  }
}
