import {Injectable, type PipeTransform} from '@nestjs/common';
import {parseSnowflakeId} from '@common/utils/snowflake.util';

/** Route param → bigint Snowflake id. Malformed → InvalidIdError (400). */
@Injectable()
export class ParseSnowflakeIdPipe implements PipeTransform<string, bigint> {
  transform(value: string): bigint {
    return parseSnowflakeId(value);
  }
}
