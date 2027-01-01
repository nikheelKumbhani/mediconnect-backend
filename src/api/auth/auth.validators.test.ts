import { describe, expect, it } from "bun:test";
import { loginSchema, registerSchema } from "./auth.validators";

describe("auth.validators", () => {
  describe("registerSchema", () => {
    it("allows valid PATIENT signup and trims + lowercases email", () => {
      const result = registerSchema.safeParse({
        email: "  Patient@Example.COM  ",
        password: "StrongPassword1!",
        role: "PATIENT",
      });

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.email).toBe("patient@example.com");
        expect(result.data.role).toBe("PATIENT");
      }
    });

    it("allows valid DOCTOR signup", () => {
      const result = registerSchema.safeParse({
        email: "doctor@example.com",
        password: "StrongPassword1!",
        role: "DOCTOR",
      });

      expect(result.success).toBe(true);
    });

    it("blocks ADMIN self-registration (privilege escalation guard)", () => {
      const result = registerSchema.safeParse({
        email: "attacker@example.com",
        password: "StrongPassword1!",
        role: "ADMIN",
      });

      expect(result.success).toBe(false);
    });

    it("rejects weak password without uppercase, number, or special char", () => {
      const result = registerSchema.safeParse({
        email: "user@example.com",
        password: "weakpassword",
        role: "PATIENT",
      });

      expect(result.success).toBe(false);
    });

    it("rejects invalid email format", () => {
      const result = registerSchema.safeParse({
        email: "not-an-email",
        password: "StrongPassword1!",
        role: "PATIENT",
      });

      expect(result.success).toBe(false);
    });
  });

  describe("loginSchema", () => {
    it("accepts valid login credentials and normalizes email", () => {
      const result = loginSchema.safeParse({
        email: "  Doctor@Example.COM ",
        password: "any-password",
      });

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.email).toBe("doctor@example.com");
      }
    });
  });
});
