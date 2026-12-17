import {Injectable} from '@nestjs/common';
import {JtiProvider} from '@platform/jwt/jti.provider';
import type {JtiGeneratorPort} from '../../domain/ports/jti-generator.port';
import {asJti, asSessionId, type Jti, type SessionId} from '../../domain/value-objects/session-ids';

@Injectable()
export class JtiGeneratorAdapter implements JtiGeneratorPort {
  constructor(private readonly jtiProvider: JtiProvider) {}

  generateJti(): Jti {
    return asJti(this.jtiProvider.generateJti());
  }

  generateSessionId(): SessionId {
    return asSessionId(this.jtiProvider.generateSessionId());
  }
}
