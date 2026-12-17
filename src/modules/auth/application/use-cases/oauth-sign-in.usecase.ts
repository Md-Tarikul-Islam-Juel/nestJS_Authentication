import {randomBytes} from 'crypto';
import {Inject, Injectable} from '@nestjs/common';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {nextSnowflakeId} from '@common/utils/snowflake.util';
import {User} from '../../domain/entities/user.entity';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';
import {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import {PASSWORD_HASHER_PORT, SESSION_TOKENS_PORT, USER_ACTIVITY_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {SessionResult} from '../types/auth-results.type';

/**
 * Sign in with Google/Facebook. A first-time email gets a verified account created on the fly.
 */
@Injectable()
export class OAuthSignInUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(SESSION_TOKENS_PORT) private readonly sessionTokens: SessionTokensPort,
    @Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: OAuthSignInCommand): Promise<SessionResult> {
    const email = Email.create(command.email);
    const user = (await this.userRepository.findByEmail(email)) ?? (await this.createOAuthUser(command, email));

    await this.userActivity.record(user.id);

    const tokens = await this.sessionTokens.startSession(user);
    return {user, tokens};
  }

  private async createOAuthUser(command: OAuthSignInCommand, email: Email): Promise<User> {
    // OAuth users never sign in with a password; store a random, unguessable one
    const passwordHash = await this.passwordHasher.hash(randomBytes(32).toString('hex'));

    const now = this.clock.now();
    const user = new User({
      id: nextSnowflakeId(),
      email,
      password: Password.create(passwordHash),
      firstName: command.firstName,
      lastName: command.lastName,
      verified: true, // the provider verified the email
      loginSource: command.loginSource,
      authorizerId: command.authorizerId,
      mfaEnabled: false,
      failedOtpAttempts: 0,
      accountLockedUntil: null,
      lastActivityAt: null,
      logoutPin: '', // legacy column
      deletedAt: null,
      createdAt: now,
      updatedAt: now
    });
    return this.userRepository.save(user);
  }
}
