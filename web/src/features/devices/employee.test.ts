import { describe, expect, it } from 'vitest';
import { employeeErrors, employeeFieldError } from './employee';

describe('employeeFieldError', () => {
  it('accepts blank and normal values', () => {
    expect(employeeFieldError('', 100)).toBeNull();
    expect(employeeFieldError('  ', 100)).toBeNull();
    expect(employeeFieldError('Asha Menon', 100)).toBeNull();
    expect(employeeFieldError("O'Brien-Núñez", 100)).toBeNull();
  });

  it('refuses too long, quotes and control characters', () => {
    expect(employeeFieldError('x'.repeat(65), 64)).toMatch(/at most 64/);
    expect(employeeFieldError('a"b', 100)).toMatch(/double quotes/);
    expect(employeeFieldError('a\tb', 100)).toMatch(/control/);
  });

  it('checks both fields with their own limits', () => {
    expect(employeeErrors('x'.repeat(100), 'y'.repeat(64))).toEqual({ name: null, id: null });
    expect(employeeErrors('x'.repeat(101), 'y'.repeat(65)).name).not.toBeNull();
    expect(employeeErrors('x', 'y'.repeat(65)).id).not.toBeNull();
  });
});
