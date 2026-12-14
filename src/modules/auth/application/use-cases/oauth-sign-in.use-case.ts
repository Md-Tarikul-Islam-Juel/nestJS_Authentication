import {randomBytes} from 'crypto';
import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {User} from '../../domain/entities/user.entity';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';
import {OAuthSignInCommand} from '../commands/oauth-sign-in.command';
import {PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import {UserMapper} from '../mappers/user.mapper';
import {LastActivityTrackService} from '../services/last-activity-track.service';
import {SessionTokenService} from '../services/session-token.service';
import type {SignInResult} from '../types/auth-results.type';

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

  async execute(command: OAuthSignInCommand): Promise<SignInResult> {
    const user = (await this.userRepository.findByEmailString(command.email)) ?? (await this.createOAuthUser(command));

    await this.lastActivity.updateLastActivityInDB(user.id);

    const tokens = await this.sessionTokens.startSession(user);
    return {
      success: true,
      message: AUTH_MESSAGES.SIGNIN_SUCCESSFUL,
      tokens,
      data: {user: UserMapper.toSignInResponse(user)}
    };
  }

  private async createOAuthUser(command: OAuthSignInCommand): Promise<User> {
    // OAuth users never sign in with a password; store a random, unguessable one
    const passwordHash = await this.passwordHasher.hash(randomBytes(32).toString('hex'), this.saltRounds);

    const user = User.create({
      email: Email.create(command.email),
      password: Password.create(passwordHash),
      firstName: command.firstName || null,
      lastName: command.lastName || null,
      verified: true,
      loginSource: command.loginSource,
      mfaEnabled: command.mfaEnabled ?? false
    });
    return this.userRepository.save(user);
  }
}
