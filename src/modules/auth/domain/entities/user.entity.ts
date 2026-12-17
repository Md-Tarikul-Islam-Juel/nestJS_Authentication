import type {LoginSource} from '../enums/login-source.enum';
import {AccountLockedError} from '../errors/account-locked.error';
import {UserAlreadyVerifiedError} from '../errors/user-already-verified.error';
import type {Email} from '../value-objects/email.vo';
import type {Password} from '../value-objects/password.vo';

/** Everything a User is made of. Passed as one object so fields can't be swapped by position. */
export interface UserProps {
  id: bigint; // Snowflake id, generated in the use case
  email: Email;
  password: Password; // read through getPassword(); never exposed as a field
  firstName: string | null;
  lastName: string | null;
  verified: boolean;
  loginSource: LoginSource;
  authorizerId: string | null;
  mfaEnabled: boolean;
  failedOtpAttempts: number;
  accountLockedUntil: Date | null;
  lastActivityAt: Date | null;
  logoutPin: string; // legacy column, no domain meaning
  deletedAt: Date | null; // soft delete
  createdAt: Date;
  updatedAt: Date;
}

/**
 * User aggregate — Constructor-Based Immutable Pattern with a props object.
 * New users are built in use cases (`new User({id: nextSnowflakeId(), ...})`); persisted users are
 * rebuilt by `UserPrismaMapper.toDomain`. Behaviour methods enforce the rules and return a new instance.
 * Time is always passed in (`now`) so the entity never reads the clock itself.
 */
export class User {
  private readonly props: Readonly<UserProps>;

  constructor(props: UserProps) {
    this.props = Object.freeze({...props});
  }

  // ── State ─────────────────────────────────────────────────────────────────

  get id(): bigint {
    return this.props.id;
  }
  get email(): Email {
    return this.props.email;
  }
  get firstName(): string | null {
    return this.props.firstName;
  }
  get lastName(): string | null {
    return this.props.lastName;
  }
  get verified(): boolean {
    return this.props.verified;
  }
  get loginSource(): LoginSource {
    return this.props.loginSource;
  }
  get authorizerId(): string | null {
    return this.props.authorizerId;
  }
  get mfaEnabled(): boolean {
    return this.props.mfaEnabled;
  }
  get failedOtpAttempts(): number {
    return this.props.failedOtpAttempts;
  }
  get accountLockedUntil(): Date | null {
    return this.props.accountLockedUntil;
  }
  get lastActivityAt(): Date | null {
    return this.props.lastActivityAt;
  }
  get logoutPin(): string {
    return this.props.logoutPin;
  }
  get deletedAt(): Date | null {
    return this.props.deletedAt;
  }
  get createdAt(): Date {
    return this.props.createdAt;
  }
  get updatedAt(): Date {
    return this.props.updatedAt;
  }

  getPassword(): Password {
    return this.props.password;
  }

  // ── Queries ───────────────────────────────────────────────────────────────

  isVerified(): boolean {
    return this.props.verified;
  }

  isLocked(now: Date): boolean {
    return this.props.accountLockedUntil !== null && now < this.props.accountLockedUntil;
  }

  isDeleted(): boolean {
    return this.props.deletedAt !== null;
  }

  /** Whole minutes (rounded up) until the lock ends; 0 when not locked. */
  lockRemainingMinutes(now: Date): number {
    if (!this.isLocked(now) || !this.props.accountLockedUntil) return 0;
    return Math.ceil((this.props.accountLockedUntil.getTime() - now.getTime()) / 60_000);
  }

  // ── Rules ─────────────────────────────────────────────────────────────────

  /** Throws AccountLockedError (403) while the account is locked. */
  assertNotLocked(now: Date): void {
    if (this.isLocked(now)) {
      throw new AccountLockedError(this.lockRemainingMinutes(now));
    }
  }

  // ── Behaviour (returns a new instance) ────────────────────────────────────

  /** Mark the email as verified. Throws UserAlreadyVerifiedError if it already is. */
  markAsVerified(now: Date): User {
    if (this.props.verified) {
      throw new UserAlreadyVerifiedError();
    }
    return this.copy({verified: true}, now);
  }

  /** Replace the password hash (change or reset). */
  changePassword(newPassword: Password, now: Date): User {
    return this.copy({password: newPassword}, now);
  }

  private copy(changes: Partial<Pick<UserProps, 'verified' | 'password'>>, now: Date): User {
    return new User({...this.props, ...changes, updatedAt: now});
  }
}

