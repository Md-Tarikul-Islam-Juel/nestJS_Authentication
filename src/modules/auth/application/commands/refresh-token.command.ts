import {parseSnowflakeId} from '@common/utils/snowflake.util';
import type {AuthUser} from '../types/auth-user.type';

/** Rotate the refresh token of the session identified by the verified refresh-token payload. */
export class RefreshTokenCommand {
  private constructor(
    public readonly userId: bigint,
    public readonly sid?: string,
    public readonly jti?: string
  ) {}

  static fromInput(session: AuthUser): RefreshTokenCommand {
    return new RefreshTokenCommand(parseSnowflakeId(session.id), session.sid, session.jti);
  }
}
