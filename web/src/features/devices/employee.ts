import { EMPLOYEE_ID_MAX, EMPLOYEE_NAME_MAX, type EmployeeSource } from '@/lib/api';

// eslint-disable-next-line no-control-regex -- control characters are exactly what is refused
const INVALID = /["\u0000-\u001f\u007f-\u009f]/;

/** Same rule as the server and the agent: optional, trimmed, at most `max` characters, no control characters or `"`. */
export function employeeFieldError(value: string, max: number): string | null {
  const v = value.trim();
  if (v.length > max) {
    return `Use at most ${max} characters.`;
  }
  return INVALID.test(v) ? 'Remove double quotes and control characters.' : null;
}

export function employeeErrors(name: string, id: string) {
  return { name: employeeFieldError(name, EMPLOYEE_NAME_MAX), id: employeeFieldError(id, EMPLOYEE_ID_MAX) };
}

export const EMPLOYEE_SOURCE_LABEL: Record<EmployeeSource, string> = {
  installer: 'entered during install',
  token: 'from the enrollment token',
  dashboard: 'set in the dashboard',
};
