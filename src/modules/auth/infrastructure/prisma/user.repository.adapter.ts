import {Injectable} from '@nestjs/common';
import {Prisma} from '@prisma/client';
import {PrismaService} from '@platform/prisma/prisma.service';
import {User} from '../../domain/entities/user.entity';
import type {PendingUserData, TransactionHandle, UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {UserPrismaMapper} from './user.prisma.mapper';

/**
 * Prisma-backed user repository.
 * Implements DATABASE_STANDARDS.md:
 * - Tx-scoped repository pattern (withTx)
 * - Soft delete (deletedAt)
 * - PII-aware queries (excludes soft-deleted by default)
 *
 * All queries live in this base class and run against `db`, which is either the
 * root Prisma client or a transaction client, so tx-scoped and non-tx
 * repositories share one implementation.
 */
abstract class PrismaUserRepositoryBase implements UserRepositoryPort {
  constructor(protected readonly db: Prisma.TransactionClient) {}

  /**
   * Returns a transaction-scoped repository bound to the provided transaction client
   * Following DATABASE_STANDARDS.md: "repo.withTx(tx) returns a repo bound to that tx"
   */
  withTx(tx: TransactionHandle): UserRepositoryPort {
    return new TransactionScopedUserRepository(tx as Prisma.TransactionClient);
  }

  async findByEmail(email: Email): Promise<User | null> {
    const prismaUser = await this.db.user.findFirst({
      where: {
        email: email.getValue(),
        deletedAt: null // Soft delete: exclude deleted rows
      }
    });
    return prismaUser ? UserPrismaMapper.toDomain(prismaUser) : null;
  }

  async findByEmailString(email: string): Promise<User | null> {
    const prismaUser = await this.db.user.findFirst({
      where: {
        email,
        deletedAt: null // Soft delete: exclude deleted rows
      }
    });
    return prismaUser ? UserPrismaMapper.toDomain(prismaUser) : null;
  }

  async findById(id: bigint): Promise<User | null> {
    const prismaUser = await this.db.user.findFirst({
      where: {
        id,
        deletedAt: null // Soft delete: exclude deleted rows
      }
    });
    return prismaUser ? UserPrismaMapper.toDomain(prismaUser) : null;
  }

  async save(user: User): Promise<User> {
    const prismaUser = await this.db.user.create({data: UserPrismaMapper.toPersistence(user)});
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async update(user: User): Promise<User> {
    const data = UserPrismaMapper.toPersistence(user);

    const prismaUser = await this.db.user.update({
      where: {id: user.id},
      data
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async delete(id: bigint): Promise<void> {
    // Soft delete: set deletedAt instead of removing record
    await this.db.user.update({
      where: {id},
      data: {
        deletedAt: new Date()
      }
    });
  }

  async hardDelete(id: bigint): Promise<void> {
    // Permanent delete: removes record from database
    await this.db.user.delete({
      where: {id}
    });
  }

  async updateVerificationStatus(id: bigint, verified: boolean): Promise<User> {
    const prismaUser = await this.db.user.update({
      where: {id},
      data: {verified}
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async updateForgotPasswordStatus(id: bigint, isForgetPassword: boolean): Promise<User> {
    const prismaUser = await this.db.user.update({
      where: {id},
      data: {isForgetPassword}
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async updatePassword(id: bigint, hashedPassword: string): Promise<User> {
    const prismaUser = await this.db.user.update({
      where: {id, deletedAt: null},
      data: {password: hashedPassword, isForgetPassword: false}
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async updateLogoutPin(id: bigint, logoutPin: string): Promise<User> {
    const prismaUser = await this.db.user.update({
      where: {id},
      data: {logoutPin}
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }

  async updateLastActivityAt(id: bigint, lastActivityAt: Date): Promise<void> {
    await this.db.user.updateMany({where: {id, deletedAt: null}, data: {lastActivityAt}});
  }

  async registerFailedOtpAttempt(id: bigint, maxAttempts: number, lockUntil: Date): Promise<{attempts: number; locked: boolean}> {
    // Atomic increment: concurrent wrong guesses each get a distinct count, so the limit can't be bypassed
    const {failedOtpAttempts} = await this.db.user.update({
      where: {id, deletedAt: null},
      data: {failedOtpAttempts: {increment: 1}},
      select: {failedOtpAttempts: true}
    });
    if (failedOtpAttempts < maxAttempts) {
      return {attempts: failedOtpAttempts, locked: false};
    }
    await this.db.user.update({where: {id}, data: {accountLockedUntil: lockUntil, failedOtpAttempts: 0}});
    return {attempts: failedOtpAttempts, locked: true};
  }

  async resetOtpAttempts(id: bigint): Promise<void> {
    await this.db.user.updateMany({where: {id, deletedAt: null}, data: {failedOtpAttempts: 0, accountLockedUntil: null}});
  }

  async getLogoutPin(id: bigint): Promise<string | null> {
    const prismaUser = await this.db.user.findFirst({
      where: {
        id,
        deletedAt: null // Soft delete: exclude deleted rows
      },
      select: {logoutPin: true}
    });
    return prismaUser ? prismaUser.logoutPin : null;
  }

  async upsertPendingUser(data: PendingUserData): Promise<User> {
    const prismaUser = await this.db.user.upsert({
      where: {email: data.email},
      update: {
        email: data.email,
        firstName: data.firstName,
        lastName: data.lastName,
        loginSource: data.loginSource,
        verified: false,
        mfaEnabled: data.mfaEnabled,
        deletedAt: null // Ensure user is not soft-deleted
      },
      create: {
        id: data.id,
        email: data.email,
        password: data.passwordHash,
        firstName: data.firstName,
        lastName: data.lastName,
        loginSource: data.loginSource,
        verified: false,
        mfaEnabled: data.mfaEnabled,
        isForgetPassword: false,
        logoutPin: '',
        deletedAt: null
      }
    });
    return UserPrismaMapper.toDomain(prismaUser);
  }
}

/**
 * Root repository injected by Nest (uses the shared Prisma client).
 */
@Injectable()
export class UserRepositoryAdapter extends PrismaUserRepositoryBase {
  constructor(prisma: PrismaService) {
    super(prisma);
  }
}

/**
 * Transaction-scoped repository: every operation is bound to the given transaction client.
 */
class TransactionScopedUserRepository extends PrismaUserRepositoryBase {}
