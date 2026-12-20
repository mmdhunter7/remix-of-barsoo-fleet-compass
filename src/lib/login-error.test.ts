import { describe, expect, it } from 'vitest';
import { loginErrorMessage } from './login-error';

describe('login failure classification', () => {
  it('reports rejected credentials as incorrect', () => {
    expect(loginErrorMessage({ code: 'invalid_credentials', status: 400, message: 'Invalid login credentials' })).toBe('نام کاربری یا رمز عبور اشتباه است');
  });
  it('does not blame the password for a failed network request', () => {
    expect(loginErrorMessage({ message: 'Failed to fetch' })).toBe('ارتباط با سرویس ورود برقرار نشد؛ اتصال اینترنت را بررسی کنید و دوباره تلاش کنید.');
  });
  it('does not blame the password for malformed imported auth data', () => {
    expect(loginErrorMessage({ code: 'unexpected_failure', status: 500, message: 'Database error querying schema' })).toBe('سرویس ورود در خواندن حساب خطا دارد؛ این خطا به معنی اشتباه بودن رمز نیست.');
  });
  it('reports disabled accounts separately', () => {
    expect(loginErrorMessage({ code: 'user_banned', message: 'User is banned' })).toBe('حساب شما غیرفعال شده است. با مدیر سیستم تماس بگیرید.');
  });
});