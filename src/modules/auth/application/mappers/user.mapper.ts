import {User} from '../../domain/entities/user.entity';
import type {Tokens} from '../../domain/ports/jwt-service.port';
import type {RegisterResult, SessionResult, SignInResult} from '../types/auth-results.type';
import type {RegisterView, SessionView, SignInView, TokensView, UserView} from '../types/auth-views.type';

/** Plain read model (e.g. a projection) that can be mapped without building an entity. */
export type UserMapperInput = {
  id: bigint;
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  createdAt: Date;
};

/** Domain → response shapes. Whitelists public fields; never the password or security state. */
export class UserMapper {
  static toResponse(user: User | UserMapperInput): UserView {
    const email = user instanceof User ? user.email.getValue() : user.email;
    return {
      id: user.id.toString(),
      email,
      firstName: user.firstName ?? '',
      lastName: user.lastName ?? '',
      createdAt: user.createdAt.toISOString()
    };
  }

  static toTokens(tokens: Tokens): TokensView {
    return {accessToken: tokens.accessToken, refreshToken: tokens.refreshToken};
  }

  static toSession(result: SessionResult): SessionView {
    return {user: UserMapper.toResponse(result.user), tokens: UserMapper.toTokens(result.tokens)};
  }

  static toSignIn(result: SignInResult): SignInView {
    if (result.kind === 'session') {
      return UserMapper.toSession(result);
    }
    return {
      user: UserMapper.toResponse(result.user),
      mfa: {required: true, type: 'email', otpExpiresInMinutes: result.otpExpiresInMinutes}
    };
  }

  static toRegister(result: RegisterResult): RegisterView {
    return {user: UserMapper.toResponse(result.user), otpExpiresInMinutes: result.otpExpiresInMinutes};
  }
}
