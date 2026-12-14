import {applyDecorators} from '@nestjs/common';
import {type HttpStatus, type Type} from '@nestjs/common';
import {ApiBearerAuth, ApiBody, ApiCreatedResponse, ApiOkResponse, ApiOperation, ApiResponse} from '@nestjs/swagger';

export interface ApiDocResponse {
  status: HttpStatus;
  description: string;
  type?: Type<unknown>;
}

export interface ApiDocOptions {
  summary: string;
  description?: string;
  /** Route requires `Authorization: Bearer <token>`; shows the lock icon in Swagger UI. */
  bearerAuth?: boolean;
  body?: Type<unknown>;
  okResponse?: {
    description: string;
    type?: Type<unknown>;
  };
  createdResponse?: {
    description: string;
    type?: Type<unknown>;
  };
  responses?: ApiDocResponse[];
}

export function ApiDoc(options: ApiDocOptions): MethodDecorator {
  const decorators: MethodDecorator[] = [
    ApiOperation({
      summary: options.summary,
      description: options.description
    })
  ];

  if (options.bearerAuth) {
    decorators.push(ApiBearerAuth());
  }

  if (options.body) {
    decorators.push(ApiBody({type: options.body}));
  }

  if (options.createdResponse) {
    decorators.push(
      ApiCreatedResponse({
        description: options.createdResponse.description,
        type: options.createdResponse.type
      })
    );
  } else if (options.okResponse) {
    decorators.push(
      ApiOkResponse({
        description: options.okResponse.description,
        type: options.okResponse.type
      })
    );
  }

  if (options.responses) {
    for (const response of options.responses) {
      decorators.push(
        ApiResponse({
          status: response.status,
          description: response.description,
          type: response.type
        })
      );
    }
  }

  return applyDecorators(...decorators);
}
