---
name: controller
description: Controller patterns - REST endpoints, guards for NestJS Clean Architecture
---

# Controller Pattern

Controllers handle HTTP requests - thin layer that delegates to services.

## Location
`src/modules/{module}/interface/controllers/{resource}.controller.ts`

## Basic Controller

```typescript
// interface/controllers/users.controller.ts
import { API_VERSIONS } from '@common/version/version.constants';
import { ApiDoc } from '@common/swagger/decorators';
import { ParseSnowflakeIdPipe } from '@common/pipes/parse-snowflake-id.pipe';
import { USER_ROUTES } from '@modules/_shared/constants';
import { usersSwagger } from '../swagger';

@ApiTags('Users')
@ApiBearerAuth()
@UseGuards(AccessTokenGuard)
@Controller({ path: USER_ROUTES.BASE, version: API_VERSIONS.V1 })
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @ApiDoc(usersSwagger.create)
  async create(@Body() dto: CreateUserDto, @CurrentUser() actor: AuthUser): Promise<UserResponseDto> {
    // 1. Extract & Transform: DTO + auth context -> Command
    const command = CreateUserCommand.fromInput(dto, actor.id);

    // 2. Delegate: Service runs the use case and returns a Domain Entity
    const user = await this.usersService.create(command);

    // 3. Map: Domain Entity -> Response DTO
    return UserMapper.toResponse(user);
  }

  @Get(USER_ROUTES.ME)
  @HttpCode(HttpStatus.OK)
  @ApiDoc(usersSwagger.getMe)
  async getMe(@CurrentUser() actor: AuthUser): Promise<UserResponseDto> {
    // Even simple reads go through a Command/Query object
    const query = GetUserByIdQuery.fromInput({ id: actor.id });
    const user = await this.usersService.getById(query);
    return UserMapper.toResponse(user);
  }

  @Patch(':id')
  @HttpCode(HttpStatus.OK)
  @ApiDoc(usersSwagger.update)
  async update(
    @Param('id', ParseSnowflakeIdPipe) id: bigint,
    @Body() dto: UpdateUserDto,                 // UpdateUserDto = PartialType(CreateUserDto)
    @CurrentUser() actor: AuthUser,
  ): Promise<UserResponseDto> {
    const command = UpdateUserCommand.fromInput({ ...dto, id }, actor.id);
    const user = await this.usersService.update(command);
    return UserMapper.toResponse(user);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)             // 204: success, no body
  @ApiDoc(usersSwagger.delete)
  async delete(@Param('id', ParseSnowflakeIdPipe) id: bigint, @CurrentUser() actor: AuthUser): Promise<void> {
    await this.usersService.delete(DeleteUserCommand.fromInput({ id }, actor.id));
  }
}
```

## Best Practices

1. **Extract & Transform** - Build a pure `Command` from the validated DTO plus auth context (`@CurrentUser()`), never pass `@Req()` deeper.
2. **Validate** - DTOs at the HTTP boundary; route params through pipes (`ParseSnowflakeIdPipe` turns the string id into `bigint`, invalid → 400).
3. **Delegate to Service ONLY** - Controllers interact only with Services. **NEVER** inject or call a UseCase or Repository from a Controller.
4. **Map & Return** - Use a `Mapper` to turn the Service's Entity into a Response DTO.
5. **Routing Constants** - Use constants (`USER_ROUTES.ME`) instead of magic strings.
6. **API Versioning** - Set the version once on `@Controller({ version })`. Add `@Version('2')` only on a handler whose contract changes (breaking change).
7. **Swagger Documentation** - Centralize definitions in `interface/swagger/*.swagger.ts` and apply them with `@ApiDoc()`.
8. **No Business Logic** - Never implement business logic here.
9. **Thin Controllers** - Keep handlers to: command → service → mapper.
10. **Use Guards** - `AccessTokenGuard` (and permission guards) for authentication/authorization; `@Throttle()` on public auth/OTP routes.
11. **Proper Status Codes** - Always set `@HttpCode()` explicitly: `201` create, `200` read/update/action, `204` delete.
12. **Exception Filters** - Errors are thrown as `DomainError`s and rendered globally as RFC 9457 Problem Details; no try/catch here.

## Paginated Response Pattern

For list endpoints, map entities and return the standard structure (see `skill-nestjs-pagination`):

```typescript
@Get()
@HttpCode(HttpStatus.OK)
async list(@Query() query: ListUsersQueryDto): Promise<PaginatedResponse<UserResponseDto>> {
  const params = PaginationHelper.normalizeParams(query, USERS_PAGINATION);
  const { data, total } = await this.usersService.list(ListUsersQuery.fromInput(query, params));

  return {
    data: UserMapper.toResponseList(data),
    pagination: PaginationHelper.createMeta(params.page, params.limit, total),
  };
}
```

## Do's and Don'ts

| Do                                     | Don't                             |
| -------------------------------------- | --------------------------------- |
| ✅ Use DTOs for validation             | ❌ Skip validation                |
| ✅ Create Commands from DTOs           | ❌ Pass DTOs or `@Req()` deep into the Service |
| ✅ Delegate ONLY to Services           | ❌ Call UseCases or Repositories directly |
| ✅ Use Mappers to return DTOs          | ❌ Return raw Entities to the client |
| ✅ Use routing constants (`ROUTES.*`)  | ❌ Hardcode route strings         |
| ✅ Use `@ApiDoc()` and controller-level versioning | ❌ Clutter controllers with raw Swagger |
| ✅ Use proper HTTP status codes        | ❌ Use wrong status codes         |
| ✅ Use `204` for successful deletion   | ❌ Return body on DELETE          |
| ✅ Use `PartialType` DTOs for PATCH    | ❌ Over-post with full DTO on PATCH |
| ✅ Handle errors with the global filter | ❌ Catch errors manually          |
| ✅ Keep controllers thin               | ❌ Make controllers do everything |
