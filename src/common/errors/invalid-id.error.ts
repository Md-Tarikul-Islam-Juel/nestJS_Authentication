import {DomainError} from './domain-error';
import {ERROR_CODES} from './error-codes';

export class InvalidIdError extends DomainError {
  constructor() {
    super('Invalid id', ERROR_CODES.INVALID_ID, 400);
  }
}
