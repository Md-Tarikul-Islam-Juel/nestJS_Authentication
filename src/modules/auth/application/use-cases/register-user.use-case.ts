import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { UNIT_OF_WORK_PORT } from '../../../../common/persistence/uow/di-tokens';
import { UnitOfWorkPort } from '../../../../common/persistence/uow/uow.port';
import { AUTH_MESSAGES } from '../../../_shared/constants';
import { LoginSource } from '../../domain/enums/login-source.enum';
import { EmailAlreadyExistsError } from '../../domain/errors/email-already-exists.error';
import type { EmailServicePort } from '../../domain/ports/email.service.port';
import type { LoggerPort } from '../../../../common/observability/logger/logger.port';
import type { UserRepositoryPort } from '../../domain/ports/user.repository.port';
import { RegisterUserCommand } from '../commands/register-user.command';
import { EMAIL_SERVICE_PORT, LOGGER_PORT, USER_REPOSITORY_PORT } from '../di-tokens';
import { UserMapper } from '../mappers/user.mapper';
import { LastActivityTrackService } from '../services/last-activity-track.service';
import { OTP_GENERATOR_PORT } from '../di-tokens';
import type { OtpGeneratorPort } from '../../domain/ports/otp-generator.port';
import { OtpService } from '../services/otp.service';
import { PASSWORD_HASHER_PORT } from '../di-tokens';
import type { PasswordHasherPort } from '../../domain/ports/password-hasher.port';
import { UserService } from '../services/user.service';
import type { SignupResult } from '../types/auth-results.type';

@Injectable()
export class RegisterUserUseCase {
  private readonly saltRounds: number;
  private readonly otpExpireTime: number;

  constructor(
    private readonly configService: ConfigService,
    @Inject(LOGGER_PORT)
    private readonly logger: LoggerPort,
    private readonly userService: UserService,
    private readonly otpService: OtpService,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(EMAIL_SERVICE_PORT)
    private readonly emailService: EmailServicePort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    private readonly lastActivityService: LastActivityTrackService,
    @Inject(UNIT_OF_WORK_PORT)
    private readonly uow: UnitOfWorkPort,
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort
  ) {
    this.saltRounds = this.configService.get<number>('authConfig.bcryptSaltRounds') ?? 10;
    this.otpExpireTime = this.configService.get<number>('authConfig.otp.otpExpireTime') ?? 5;
  }

  async execute(command: RegisterUserCommand): Promise<SignupResult> {
    try {
      const existingUser = await this.userService.findUserByEmail(command.email);

      if (existingUser && existingUser.verified === true) {
        this.logger.error({
          message: AUTH_MESSAGES.USER_ALREADY_EXISTS,
          details: {email: command.email}
        });

        throw new EmailAlreadyExistsError(command.email);
      }

      const hashedPassword = await this.passwordHasher.hash(command.password, this.saltRounds);

      // Transaction boundary via UoW; all persistence goes through the repository port
      const createdUser = await this.uow.withTransaction(tx =>
        this.userRepository.withTx(tx).upsertPendingUser({
          email: command.email,
          passwordHash: hashedPassword,
          firstName: command.firstName,
          lastName: command.lastName,
          loginSource: LoginSource.DEFAULT,
          mfaEnabled: command.mfaEnabled || false
        })
      );

      await this.sendOtp(createdUser.email.getValue());

      await this.lastActivityService.updateLastActivityInDB(createdUser.id);

      const signupResponseUser = UserMapper.toSignupResponse(createdUser);

      return {
        success: true,
        message: `${AUTH_MESSAGES.SIGNUP_SUCCESSFUL} and please ${AUTH_MESSAGES.VERIFY_YOUR_USER}`,
        data: {
          user: signupResponseUser,
          otp: {
            timeout: this.otpExpireTime,
            unit: 'mins'
          }
        }
      };
    } catch (error) {
      // Log error with full context
      this.logger.error({
        message: 'Error during user registration',
        details: {
          email: command.email,
          error: error instanceof Error ? error.message : String(error),
          stack: error instanceof Error ? error.stack : undefined
        }
      });

      // Re-throw domain errors and other exceptions to be handled by the filter
      throw error;
    }
  }

  private async sendOtp(email: string): Promise<void> {
    try {
      const otp = this.otpGenerator.generate(6);

      // Try to store OTP - if it fails, log but don't block registration
      // User can resend OTP later
      try {
        await this.otpService.storeOtp(email, otp, this.otpExpireTime);
      } catch (otpStorageError) {
        this.logger.error({
          message: 'Failed to store OTP in Redis, but user registration succeeded',
          details: {
            email,
            error: otpStorageError instanceof Error ? otpStorageError.message : String(otpStorageError)
          }
        });
        // Don't throw - allow registration to succeed even if OTP storage fails
        // User can use resend OTP endpoint later
      }

      // Try to send email - if it fails, log but don't block registration
      try {
        await this.emailService.sendOtpEmail(email, otp, this.otpExpireTime);
      } catch (emailError) {
        this.logger.error({
          message: 'Failed to send OTP email, but user registration succeeded',
          details: {email, error: emailError instanceof Error ? emailError.message : String(emailError)}
        });
        // Don't throw - user is registered, email failure is not critical for signup
      }
    } catch (error) {
      // This catch block is for unexpected errors during OTP generation
      this.logger.error({
        message: 'Unexpected error during OTP generation',
        details: {email, error: error instanceof Error ? error.message : String(error)}
      });
      // Don't throw - allow registration to succeed, user can resend OTP
    }
  }
}
