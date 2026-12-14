import {type User as PrismaUser} from '@prisma/client';
import {User} from '../../domain/entities/user.entity';
import {Email} from '../../domain/value-objects/email.vo';
import {Password} from '../../domain/value-objects/password.vo';

export class UserPrismaMapper {
  static toDomain(prismaUser: PrismaUser): User {
    return User.restore({
      id: prismaUser.id,
      email: Email.create(prismaUser.email),
      password: Password.create(prismaUser.password),
      firstName: prismaUser.firstName,
      lastName: prismaUser.lastName,
      verified: prismaUser.verified,
      loginSource: prismaUser.loginSource,
      authorizerId: prismaUser.authorizerId,
      mfaEnabled: prismaUser.mfaEnabled,
      failedOtpAttempts: prismaUser.failedOtpAttempts,
      accountLockedUntil: prismaUser.accountLockedUntil,
      lastActivityAt: prismaUser.lastActivityAt,
      logoutPin: prismaUser.logoutPin,
      deletedAt: prismaUser.deletedAt,
      createdAt: prismaUser.createdAt,
      updatedAt: prismaUser.updatedAt
    });
  }

  static toPersistence(domainUser: User): Partial<PrismaUser> {
    return {
      id: domainUser.id,
      email: domainUser.email.getValue(),
      password: domainUser.getPassword().getHashedValue(),
      firstName: domainUser.firstName,
      lastName: domainUser.lastName,
      verified: domainUser.verified,
      loginSource: domainUser.loginSource,
      authorizerId: domainUser.authorizerId,
      mfaEnabled: domainUser.mfaEnabled,
      failedOtpAttempts: domainUser.failedOtpAttempts,
      accountLockedUntil: domainUser.accountLockedUntil,
      lastActivityAt: domainUser.lastActivityAt,
      logoutPin: domainUser.logoutPin,
      deletedAt: domainUser.deletedAt,
      createdAt: domainUser.createdAt,
      updatedAt: domainUser.updatedAt
    };
  }
}
