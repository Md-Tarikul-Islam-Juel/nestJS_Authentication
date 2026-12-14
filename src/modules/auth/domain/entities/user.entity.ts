import {type Email} from '../value-objects/email.vo';
import {type Password} from '../value-objects/password.vo';

/** Full persisted state of a user. */
export interface UserProps {
  id: number;
  email: Email;
  password: Password;
  firstName: string | null;
  lastName: string | null;
  verified: boolean;
  loginSource: string;
  authorizerId: string | null;
  mfaEnabled: boolean;
  failedOtpAttempts: number;
  accountLockedUntil: Date | null;
  lastActivityAt: Date | null;
  logoutPin: string;
  /** Soft delete timestamp */
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

/** Input for a brand-new user; everything else gets a default. */
export interface NewUserProps {
  email: Email;
  /** Already hashed */
  password: Password;
  firstName?: string | null;
  lastName?: string | null;
  verified: boolean;
  loginSource: string;
  mfaEnabled?: boolean;
}

/** Fields that may change when an existing email registers again. */
export interface ReRegisterProps {
  firstName?: string | null;
  lastName?: string | null;
  verified: boolean;
  loginSource: string;
  mfaEnabled?: boolean;
}

export class User {
  public readonly id: number;
  public readonly email: Email;
  private password: Password;
  public readonly firstName: string | null;
  public readonly lastName: string | null;
  public readonly verified: boolean;
  public readonly loginSource: string;
  public readonly authorizerId: string | null;
  public readonly mfaEnabled: boolean;
  public readonly failedOtpAttempts: number;
  public readonly accountLockedUntil: Date | null;
  public readonly lastActivityAt: Date | null;
  public readonly logoutPin: string;
  public readonly deletedAt: Date | null;
  public readonly createdAt: Date;
  public readonly updatedAt: Date;

  private constructor(props: UserProps) {
    this.id = props.id;
    this.email = props.email;
    this.password = props.password;
    this.firstName = props.firstName;
    this.lastName = props.lastName;
    this.verified = props.verified;
    this.loginSource = props.loginSource;
    this.authorizerId = props.authorizerId;
    this.mfaEnabled = props.mfaEnabled;
    this.failedOtpAttempts = props.failedOtpAttempts;
    this.accountLockedUntil = props.accountLockedUntil;
    this.lastActivityAt = props.lastActivityAt;
    this.logoutPin = props.logoutPin;
    this.deletedAt = props.deletedAt;
    this.createdAt = props.createdAt;
    this.updatedAt = props.updatedAt;
  }

  /** New, not-yet-persisted user (`id` 0 until the database assigns one). */
  static create(props: NewUserProps): User {
    const now = new Date();
    return new User({
      id: 0,
      email: props.email,
      password: props.password,
      firstName: props.firstName ?? null,
      lastName: props.lastName ?? null,
      verified: props.verified,
      loginSource: props.loginSource,
      authorizerId: null,
      mfaEnabled: props.mfaEnabled ?? false,
      failedOtpAttempts: 0,
      accountLockedUntil: null,
      lastActivityAt: null,
      logoutPin: '',
      deletedAt: null,
      createdAt: now,
      updatedAt: now
    });
  }

  /** Rebuild from persisted state. Only the persistence mapper should call this. */
  static restore(props: UserProps): User {
    return new User(props);
  }

  /** Existing email registers again: update profile/source and clear any soft delete. */
  reRegister(changes: ReRegisterProps): User {
    return this.with({
      firstName: changes.firstName || this.firstName,
      lastName: changes.lastName || this.lastName,
      verified: changes.verified,
      loginSource: changes.loginSource,
      mfaEnabled: changes.mfaEnabled || this.mfaEnabled,
      deletedAt: null
    });
  }

  private with(changes: Partial<UserProps>): User {
    return new User({...this.toProps(), ...changes});
  }

  private toProps(): UserProps {
    return {
      id: this.id,
      email: this.email,
      password: this.password,
      firstName: this.firstName,
      lastName: this.lastName,
      verified: this.verified,
      loginSource: this.loginSource,
      authorizerId: this.authorizerId,
      mfaEnabled: this.mfaEnabled,
      failedOtpAttempts: this.failedOtpAttempts,
      accountLockedUntil: this.accountLockedUntil,
      lastActivityAt: this.lastActivityAt,
      logoutPin: this.logoutPin,
      deletedAt: this.deletedAt,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt
    };
  }

  updatePassword(newPassword: Password): void {
    this.password = newPassword;
  }

  getPassword(): Password {
    return this.password;
  }

  isVerified(): boolean {
    return this.verified;
  }

  isLocked(): boolean {
    if (!this.accountLockedUntil) {
      return false;
    }
    return new Date() < this.accountLockedUntil;
  }

  markAsVerified(): User {
    return this.with({verified: true});
  }

  isDeleted(): boolean {
    return this.deletedAt !== null;
  }
}
