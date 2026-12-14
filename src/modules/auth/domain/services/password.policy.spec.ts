import { DEFAULT_PASSWORD_RULES, PasswordPolicy } from './password.policy';

describe('PasswordPolicy', () => {
  it('accepts a strong password', () => {
    expect(PasswordPolicy.validate('Str0ng!Pwd#9x')).toEqual({ isValid: true });
  });

  it.each([
    ['', 'Password is required'],
    ['Ab1!', 'at least 8'],
    ['alllower1!x', 'uppercase'],
    ['ALLUPPER1!X', 'lowercase'],
    ['NoDigits!Here', 'number'],
    ['NoSpecial1Here', 'special character'],
    ['Paass1!word', 'repeating'],
    ['Xabc1!Qwerty', 'sequential']
  ])('rejects %p (%s)', (password, fragment) => {
    const result = PasswordPolicy.validate(password);
    expect(result.isValid).toBe(false);
    if (!result.isValid) expect(result.error).toContain(fragment);
  });

  it('rejects blocked passwords when the blacklist is on', () => {
    const rules = { ...DEFAULT_PASSWORD_RULES, requireUppercase: false, requireSpecialCharacters: false, disallowSequential: false, disallowRepeating: false };
    const result = PasswordPolicy.validate('password1', rules);
    expect(result).toEqual({ isValid: false, error: 'The password provided is too common and not allowed.' });
  });
});
