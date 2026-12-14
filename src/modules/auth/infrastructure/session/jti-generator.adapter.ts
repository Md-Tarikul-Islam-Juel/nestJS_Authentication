import { Injectable } from '@nestjs/common';
import { JtiProvider } from '../../../../platform/jwt/jti.provider';
import { JtiGeneratorPort } from '../../domain/ports/jti-generator.port';

@Injectable()
export class JtiGeneratorAdapter implements JtiGeneratorPort {
  constructor(private readonly jtiProvider: JtiProvider) {}

  generateJti(): string {
    return this.jtiProvider.generateJti();
  }

  generateSessionId(): string {
    return this.jtiProvider.generateSessionId();
  }
}
