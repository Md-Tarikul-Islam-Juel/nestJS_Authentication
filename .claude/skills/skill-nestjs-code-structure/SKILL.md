---
name: nestjs-code-structure
description: Templates and responsibilities for controller, DTO, command, service, use case, mapper, entity, value object, port, repository adapter and module wiring. Use when writing or restructuring any of them.
---

# Code Structure

> Code samples use placeholder names (`User`, `UsersController`, `USER_ROUTES`, `usersSwagger`, `CreateUserInput`) — replace with the real module's names; verify every import path exists.

Flow: `Controller(DTO→Command) → Service → UseCase(ports, UoW) → Port ← Adapter`; result mapped to response DTO in the controller.

## Controller
```ts
@ApiTags('Users') @ApiBearerAuth()
@Controller({path: USER_ROUTES.BASE, version: '1'})
export class UsersController {
  constructor(private readonly users: UserService) {}
  @Post() @HttpCode(HttpStatus.CREATED) @ApiDoc(usersSwagger.create)
  @UseGuards(AccessTokenStrategy, OrgContextGuard, MembershipGuard, PermissionGuard)
  @RequirePermissions({resource: 'user', action: 'create'})
  async create(@Body() dto: CreateUserDto, @Req() req: AuthenticatedRequest): Promise<UserResponseDto> {
    return UserMapper.toResponse(await this.users.create(CreateUserCommand.fromInput(dto, req.user.id)));
  }
}
```
Only: DTO validation, command building (+auth context), call the **service**, map, `@HttpCode`, route constants, `@ApiDoc`, guards. No logic, no try/catch.

## DTO (`interface/dto/request|response`)
Request: class-validator on every field (`@MaxLength` on strings, `@Type(() => Number)` for query numbers, `@ValidateNested() @Type()`), `@ApiProperty({example})`. Response: `@ApiProperty` on all fields, IDs as `string`, no secrets.

## Command
```ts
export class CreateUserCommand {
  private constructor(readonly email: string, readonly name: string, readonly actorId: bigint) {}
  static fromInput(i: CreateUserInput, actorId: bigint) { return new CreateUserCommand(i.email.trim().toLowerCase(), i.name, actorId); }
}
```
Immutable; input typed by `application/types/*-inputs.type.ts` (DTO satisfies it structurally).

## Service
Thin facade: command in → one use case → entity/result out. No HTTP, no Prisma, no repositories (even simple CRUD goes through a use case).

## Use case
```ts
@Injectable()
export class CreateUserUseCase {
  constructor(@Inject(USER_REPOSITORY_PORT) private readonly users: UserRepositoryPort,
              @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort) {}
  async execute(cmd: CreateUserCommand): Promise<User> {
    if (await this.users.findByEmail(Email.create(cmd.email))) throw new EmailAlreadyExistsError();
    const user = User.create({id: nextSnowflakeId(), email: Email.create(cmd.email), name: cmd.name});
    return this.uow.withTransaction(tx => this.users.withTx(tx).save(user));
  }
}
```
One action; ports by token; IDs generated here; domain errors; returns entity or result type.

## Mappers
`application/mappers/x.mapper.ts`: `toResponse(entity)` — unwrap VOs, bigint→string, null-safe. `infrastructure/prisma/x.prisma.mapper.ts`: `toDomain(row)`/`toPersistence(entity)` — only place with Prisma types.

## Entity / Value object
- Entity: `public readonly` fields, secrets `private` + getter, `static create()` enforcing invariants, behaviour methods (`isLocked()`, `markVerified()`), no public setters; rebuilt only by the Prisma mapper.
- VO: private ctor + `static create()` that validates and throws a domain error, immutable, sync, no I/O, `equals()`, `getValue()`.

## Port / adapter / module
- Port: interface of domain types only; token `export const X_PORT = Symbol('XPort')` in `application/di-tokens.ts`.
- Repository adapter: queries in abstract base taking `Prisma.TransactionClient`; `@Injectable() XRepositoryAdapter extends Base { constructor(p: PrismaService) { super(p); } }`; `withTx(tx)` returns tx-scoped subclass; filters tenant + soft delete; no business rules; no `$transaction`.
- Module: `providers: [Service, UseCase, {provide: X_PORT, useClass: XAdapter}]`, `exports: [Service]`. Verify with build + boot.
