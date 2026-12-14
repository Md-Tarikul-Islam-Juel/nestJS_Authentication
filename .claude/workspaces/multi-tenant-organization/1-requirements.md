# User↔Business Explicit Mapping

```
┌──────────┐     ┌──────────────────┐     ┌──────────┐
│   User   │────►│  UserBusiness    │◄────│ Business │
│          │     │  - userId        │     │          │
│          │     │  - businessId    │     │          │
└──────────┘     └──────────────────┘     └──────────┘
```

---

## Schema

### New: `UserBusiness`

```prisma
model UserBusiness {
  userId     BigInt
  businessId BigInt
  createdAt  DateTime @default(now())
  updatedAt  DateTime @updatedAt

  user     User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  business Business @relation(fields: [businessId], references: [id], onDelete: Cascade)

  @@id([userId, businessId])
  @@map("user_businesses")
}
```

### Modify: `User`

```diff
model User {
  // ... existing fields unchanged ...
- business    Business[]
+ memberships UserBusiness[]
}
```

### Modify: `Business`

```diff
model Business {
  // ... existing fields unchanged ...
  ownerId  BigInt   // KEPT — tracks who created the business
- owner    User     @relation(fields: [ownerId], references: [id], onDelete: Cascade)
+ createdBy User   @relation("BusinessCreator", fields: [ownerId], references: [id], onDelete: Cascade)
+ members  UserBusiness[]
}
```

---

## Migration

```sql
CREATE TABLE user_businesses (
  user_id     BIGINT NOT NULL,
  business_id BIGINT NOT NULL,
  joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  PRIMARY KEY (user_id, business_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (business_id) REFERENCES businesses(id) ON DELETE CASCADE
);
```

**Backfill:**
```typescript
for (const b of await prisma.business.findMany()) {
  await prisma.userBusiness.create({
    data: { userId: b.ownerId, businessId: b.id, joinedAt: b.createdAt },
  });
}
```

---

## Registration — Auto-Create Default Business

In `register-user.use-case.ts`:

```typescript
// After user creation:
const business = await prisma.business.create({
  data: {
    name: `${firstName}'s Business`,
    slug: `biz-${snowflake()}`,
    ownerId: user.id,
  },
});

await prisma.userBusiness.create({
  data: { userId: user.id, businessId: business.id },
});
```

---

## Files Changed

| File | Action |
|------|--------|
| `prisma/schema.prisma` | MODIFY — add `UserBusiness`, update relations |
| `src/modules/auth/.../register-user.use-case.ts` | MODIFY — auto-create business + membership |
