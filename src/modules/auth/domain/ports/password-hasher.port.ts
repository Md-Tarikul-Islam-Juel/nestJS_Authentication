/**
 * Password Hasher Port
 * Domain layer abstraction for password hashing operations
 */
export interface PasswordHasherPort {
  /**
   * Hash a plain text password (cost factor is an adapter concern, set from config)
   * @param password - Plain text password to hash
   * @returns Hashed password string
   */
  hash(password: string): Promise<string>;

  /**
   * Compare a plain text password with a hashed password
   * @param plainPassword - Plain text password to verify
   * @param hashedPassword - Hashed password to compare against
   * @returns True if passwords match, false otherwise
   */
  compare(plainPassword: string, hashedPassword: string): Promise<boolean>;

  /**
   * Synchronously compare a plain text password with a hashed password
   * Use sparingly - prefer async compare() method
   * @param plainPassword - Plain text password to verify
   * @param hashedPassword - Hashed password to compare against
   * @returns True if passwords match, false otherwise
   */
  compareSync(plainPassword: string, hashedPassword: string): boolean;
}
