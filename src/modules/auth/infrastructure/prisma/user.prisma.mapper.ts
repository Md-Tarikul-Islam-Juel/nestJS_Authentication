import {type Prisma, type User as PrismaUser} from '@prisma/client';
import {User} from '../../domain/entities/user.entity';
import {toLoginSource} from '../../domain/enums/login-source.enum';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';

export class UserPrismaMapper {
  static toDomain(row: PrismaUser): User {
    return new User({
      id: row.id,
      email: Email.create(row.email),
      password: Password.create(row.password),
      firstName: row.firstName,
      lastName: row.lastName,
      verified: row.verified,
      loginSource: toLoginSource(row.loginSource),
      authorizerId: row.authorizerId,
      mfaEnabled: row.mfaEnabled,
      failedOtpAttempts: row.failedOtpAttempts,
      accountLockedUntil: row.accountLockedUntil,
      lastActivityAt: row.lastActivityAt,
      logoutPin: row.logoutPin,
      deletedAt: row.deletedAt,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt
    });
  }

  /** Full row for create; `isForgetPassword` is a legacy column with no domain meaning. */
  static toPersistence(user: User): Prisma.UserUncheckedCreateInput {
    return {
      id: user.id,
      email: user.email.getValue(),
      password: user.getPassword().getHashedValue(),
      firstName: user.firstName,
      lastName: user.lastName,
      verified: user.verified,
      loginSource: user.loginSource,
      authorizerId: user.authorizerId,
      mfaEnabled: user.mfaEnabled,
      failedOtpAttempts: user.failedOtpAttempts,
      accountLockedUntil: user.accountLockedUntil,
      lastActivityAt: user.lastActivityAt,
      logoutPin: user.logoutPin,
      deletedAt: user.deletedAt,
      isForgetPassword: false,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt
    };
  }

  /**
   * Entity-owned fields for `update(user)`. Deliberately excludes failedOtpAttempts,
   * accountLockedUntil and lastActivityAt: those are changed atomically elsewhere,
   * and writing a stale copy back would undo concurrent changes (e.g. reset a lockout counter).
   */
  static toUpdate(user: User): Prisma.UserUncheckedUpdateInput {
    return {
      password: user.getPassword().getHashedValue(),
      firstName: user.firstName,
      lastName: user.lastName,
      verified: user.verified,
      loginSource: user.loginSource,
      authorizerId: user.authorizerId,
      mfaEnabled: user.mfaEnabled,
      updatedAt: user.updatedAt
    };
  }
}
