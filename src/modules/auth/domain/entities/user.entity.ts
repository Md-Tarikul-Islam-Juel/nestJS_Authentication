import {UserAlreadyVerifiedError} from '../errors/user-already-verified.error';
import type {Email} from '../value-objects/email.vo';
import type {Password} from '../value-objects/password.vo';

/**
 * User aggregate — Constructor-Based Immutable Pattern.
 * New users are built in use cases (`new User(nextSnowflakeId(), ...)`); persisted users are
 * rebuilt by `UserPrismaMapper.toDomain`. State changes return a new instance.
 */
export class User {
  constructor(
    public readonly id: bigint, // Snowflake id, generated in the use case
    public readonly email: Email,
    private readonly password: Password, // private: never exposed directly
    public readonly firstName: string | null,
    public readonly lastName: string | null,
    public readonly verified: boolean,
    public readonly loginSource: string,
    public readonly authorizerId: string | null,
    public readonly mfaEnabled: boolean,
    public readonly failedOtpAttempts: number,
    public readonly accountLockedUntil: Date | null,
    public readonly lastActivityAt: Date | null,
    public readonly logoutPin: string,
    public readonly deletedAt: Date | null, // soft delete
    public readonly createdAt: Date,
    public readonly updatedAt: Date
  ) {}

  // ── Queries ───────────────────────────────────────────────────────────────

  getPassword(): Password {
    return this.password;
  }

  isVerified(): boolean {
    return this.verified;
  }

  isLocked(now: Date = new Date()): boolean {
    return this.accountLockedUntil !== null && now < this.accountLockedUntil;
  }

  isDeleted(): boolean {
    return this.deletedAt !== null;
  }

  // ── Immutable behaviour ───────────────────────────────────────────────────

  markAsVerified(): User {
    if (this.verified) {
      throw new UserAlreadyVerifiedError();
    }
    return this.copy({verified: true});
  }

  withPassword(newPassword: Password): User {
    return this.copy({password: newPassword});
  }

  private copy(changes: {verified?: boolean; password?: Password}): User {
    return new User(
      this.id,
      this.email,
      changes.password ?? this.password,
      this.firstName,
      this.lastName,
      changes.verified ?? this.verified,
      this.loginSource,
      this.authorizerId,
      this.mfaEnabled,
      this.failedOtpAttempts,
      this.accountLockedUntil,
      this.lastActivityAt,
      this.logoutPin,
      this.deletedAt,
      this.createdAt,
      new Date()
    );
  }
}
