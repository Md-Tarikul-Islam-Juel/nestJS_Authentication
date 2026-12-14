import type {User} from '../../domain/entities/user.entity';
import type {AuthUserResult} from '../types/auth-results.type';

/** User entity → API response shape. Only public profile fields; never the password or security state. */
export class UserMapper {
  static toSignInResponse(user: User): AuthUserResult {
    return {
      id: user.id,
      email: user.email.getValue(),
      firstName: user.firstName ?? '',
      lastName: user.lastName ?? ''
    };
  }

  static toSignupResponse(user: User): AuthUserResult {
    return {...UserMapper.toSignInResponse(user), createdAt: user.createdAt};
  }
}
