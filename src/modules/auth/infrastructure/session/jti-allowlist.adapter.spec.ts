import { JtiAllowlistAdapter } from './jti-allowlist.adapter';

function fakeRedis() {
  const store = new Map<string, string>();
  return {
    get: jest.fn(async (k: string) => store.get(k) ?? null),
    set: jest.fn(async (k: string, v: string) => void store.set(k, v)),
    del: jest.fn(async (k: string) => void store.delete(k))
  };
}

describe('JtiAllowlistAdapter', () => {
  const config = { get: () => 'test:' } as any;
  let redis: ReturnType<typeof fakeRedis>;
  let adapter: JtiAllowlistAdapter;

  beforeEach(() => {
    redis = fakeRedis();
    adapter = new JtiAllowlistAdapter(config, redis as any);
  });

  it('builds a prefixed session key', () => {
    expect(adapter.getSessionJtiKey('s1')).toBe('test:session:s1:jti');
  });

  it('rotates only when the expected jti matches', async () => {
    await adapter.setCurrentJtiForSession('s1', 'jti-1', 60);
    expect(await adapter.rotateIfMatches('s1', 'jti-1', 'jti-2', 60)).toBe(true);
    expect(await adapter.getCurrentJtiForSession('s1')).toBe('jti-2');
  });

  it('rejects reuse of an old jti', async () => {
    await adapter.setCurrentJtiForSession('s1', 'jti-2', 60);
    expect(await adapter.rotateIfMatches('s1', 'jti-1', 'jti-3', 60)).toBe(false);
    expect(await adapter.getCurrentJtiForSession('s1')).toBe('jti-2');
  });

  it('revokes a session', async () => {
    await adapter.setCurrentJtiForSession('s1', 'jti-1', 60);
    await adapter.revokeSession('s1');
    expect(await adapter.getCurrentJtiForSession('s1')).toBeNull();
  });
});
