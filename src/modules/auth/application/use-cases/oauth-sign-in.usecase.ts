import {randomBytes} from 'crypto';
import {nextSnowflakeId} from '@common/utils/snowflake.util';
import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {User} from '../../domain/entities/user.entity';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';
import {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import {PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import {LastActivityTrackService} from '../services/last-activity-track.service';
import {SessionTokenService} from '../services/session-token.service';
import type {SessionResult} from '../types/auth-results.type';

/**
 * Sign in with Google/Facebook. A first-time email gets a verified account created on the fly.
 */
@Injectable()
export class OAuthSignInUseCase {
  private readonly saltRounds: number;

  constructor(
    configService: ConfigService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    private readonly sessionTokens: SessionTokenService,
    private readonly lastActivity: LastActivityTrackService
  ) {
    this.saltRounds = configService.getOrThrow<number>('authConfig.bcryptSaltRounds');
  }

  async execute(command: OAuthSignInCommand): Promise<SessionResult> {
    const user = (await this.userRepository.findByEmailString(command.email)) ?? (await this.createOAuthUser(command));

    await this.lastActivity.updateLastActivityInDB(user.id);

    const tokens = await this.sessionTokens.startSession(user);
    return {user, tokens};
  }

  private async createOAuthUser(command: OAuthSignInCommand): Promise<User> {
    // OAuth users never sign in with a password; store a random, unguessable one
    const passwordHash = await this.passwordHasher.hash(randomBytes(32).toString('hex'), this.saltRounds);

    const now = new Date();
    const user = new User(
      nextSnowflakeId(),
      Email.create(command.email),
      Password.create(passwordHash),
      command.firstName,
      command.lastName,
      true, // verified: the provider verified the email
      command.loginSource,
      command.authorizerId,
      false, // mfaEnabled
      0, // failedOtpAttempts
      null, // accountLockedUntil
      null, // lastActivityAt
      '', // logoutPin (legacy column)
      null, // deletedAt
      now,
      now
    );
    return this.userRepository.save(user);
  }
}
