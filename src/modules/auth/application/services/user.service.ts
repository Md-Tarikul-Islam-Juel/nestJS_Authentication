import {Inject, Injectable} from '@nestjs/common';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import {USER_REPOSITORY_PORT, LOGGER_PORT, PASSWORD_HASHER_PORT} from '../di-tokens';
import type {ExistingUser} from '../types/auth.types';
import {User} from '../../domain/entities/user.entity';
import {LoginSource} from '../../domain/enums/login-source.enum';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {CommonAuthService} from './common-auth.service';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';
import type {OAuthInput, SignupInput} from '../types/auth-inputs.type';

const failedToChangePassword = AUTH_MESSAGES.FAILED_TO_CHANGE_PASSWORD;
const oldPasswordIsRequired = AUTH_MESSAGES.OLD_PASSWORD_REQUIRED;

/**
 * User Service
 * Application layer service for user operations
 */
@Injectable()
export class UserService {
  constructor(
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort,
    private readonly commonAuthService: CommonAuthService,
    @Inject(LOGGER_PORT)
    private readonly logger: LoggerPort,
    @Inject(PASSWORD_HASHER_PORT)
    private readonly passwordHasher: PasswordHasherPort
  ) {}

  /**
   * Convert User domain entity to ExistingUser
   */
  private toExistingUser(user: User): ExistingUser {
    return {
      id: user.id,
      email: user.email.getValue(),
      password: user.getPassword().getHashedValue(),
      firstName: user.firstName || '',
      lastName: user.lastName || '',
      verified: user.verified,
      isForgetPassword: false, // This field is not in User entity, defaulting to false
      mfaEnabled: user.mfaEnabled,
      failedOtpAttempts: user.failedOtpAttempts,
      accountLockedUntil: user.accountLockedUntil || undefined
    };
  }

  async findUserByEmail(email: string): Promise<ExistingUser | null> {
    const user = await this.userRepository.findByEmailString(email);
    if (!user) {
      return null;
    }
    return this.toExistingUser(user);
  }

  async createUser(userData: SignupInput | OAuthInput, password: string, loginSource: LoginSource, verified: boolean): Promise<ExistingUser> {
    const existingUser = await this.userRepository.findByEmailString(userData.email);

    if (existingUser) {
      const updatedUser = existingUser.reRegister({
        firstName: userData.firstName,
        lastName: userData.lastName,
        verified,
        loginSource,
        mfaEnabled: userData.mfaEnabled
      });
      const savedUser = await this.userRepository.update(updatedUser);
      return this.toExistingUser(savedUser);
    }

    const newUser = User.create({
      email: Email.create(userData.email),
      password: Password.create(password), // already hashed
      firstName: userData.firstName || null,
      lastName: userData.lastName || null,
      verified,
      loginSource,
      mfaEnabled: userData.mfaEnabled || false
    });
    const savedUser = await this.userRepository.save(newUser);
    return this.toExistingUser(savedUser);
  }

  async updateUserVerificationStatus(email: string, verified: boolean): Promise<void> {
    const user = await this.userRepository.findByEmailString(email);
    if (!user) {
      throw new UserNotFoundError();
    }
    await this.userRepository.updateVerificationStatus(user.id, verified);
  }

  async updateForgotPasswordStatus(email: string, isForgetPassword: boolean): Promise<ExistingUser> {
    const user = await this.userRepository.findByEmailString(email);
    if (!user) {
      throw new UserNotFoundError();
    }
    const updatedUser = await this.userRepository.updateForgotPasswordStatus(user.id, isForgetPassword);
    return this.toExistingUser(updatedUser);
  }

  async updateLogoutPin(userId: number, logoutPin: string): Promise<void> {
    const user = await this.userRepository.findById(userId);
    if (!user) {
      throw new UserNotFoundError();
    }
    await this.userRepository.updateLogoutPin(userId, logoutPin);
  }

  authenticateUser(user: ExistingUser, password: string): void {
    const isPasswordValid = this.passwordHasher.compareSync(password, user.password);

    if (!isPasswordValid) {
      // Log invalid password attempt with email (automatically masked by logger)
      // Context automatically detected from call stack
      this.logger.error('Authentication failed. Invalid password provided.', undefined, undefined, {
        email: user.email, // Will be automatically masked: "md***@gmail.com"
        userId: user.id,
        loginAttempt: 'invalid_password'
      });
      throw new InvalidCredentialsError();
    }

    if (!user.verified) {
      // Context automatically detected from call stack
      this.logger.error(`Authentication failed. User ${user.email} is not verified.`, undefined, undefined, {userId: user.id});
      throw new UserNotVerifiedError(user.email);
    }
  }

  /**
   * Check a user may change their password.
   * Normal flow requires a matching `oldPassword`; the forget-password flow (OTP-verified) skips it.
   */
  assertCanChangePassword(user: ExistingUser, oldPassword: string | undefined, isForgetPassword: boolean): void {
    if (!isForgetPassword) {
      if (!oldPassword) {
        this.logger.error({message: oldPasswordIsRequired, details: {userId: user.id}});
        throw new InvalidCredentialsError();
      }

      if (!this.passwordHasher.compareSync(oldPassword, user.password)) {
        this.logger.error({message: `${failedToChangePassword} because password not matched`, details: {userId: user.id}});
        throw new InvalidCredentialsError();
      }
    }

    if (!user.verified) {
      this.logger.error({message: failedToChangePassword, details: {userId: user.id}});
      throw new UserNotVerifiedError(user.email);
    }
  }
}
