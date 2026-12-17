import {Inject, Injectable} from '@nestjs/common';
import * as bcrypt from 'bcrypt';
import authConfig, {type AuthConfig} from '@config/auth.config';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';

/**
 * PasswordHasherPort over bcrypt. The cost factor (`BCRYPT_SALT_ROUNDS`) is owned here,
 * so callers never deal with hashing parameters.
 */
@Injectable()
export class PasswordHasherAdapter implements PasswordHasherPort {
  private readonly saltRounds: number;

  constructor(@Inject(authConfig.KEY) config: AuthConfig) {
    this.saltRounds = config.bcryptSaltRounds;
  }

  hash(password: string): Promise<string> {
    return bcrypt.hash(password, this.saltRounds);
  }

  compare(plainPassword: string, hashedPassword: string): Promise<boolean> {
    return bcrypt.compare(plainPassword, hashedPassword);
  }

  /** Blocks the event loop — prefer `compare()`. */
  compareSync(plainPassword: string, hashedPassword: string): boolean {
    return bcrypt.compareSync(plainPassword, hashedPassword);
  }
}
