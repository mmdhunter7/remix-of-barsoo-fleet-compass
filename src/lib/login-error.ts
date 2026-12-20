/** Credential failures must not hide connectivity or authentication-service failures. */
export function loginErrorMessage(error: { code?: string; status?: number; message: string }): string {
  if (error.code === 'user_banned' || /banned/i.test(error.message)) return 'حساب شما غیرفعال شده است. با مدیر سیستم تماس بگیرید.';
  if (error.code === 'invalid_credentials' || /invalid login credentials/i.test(error.message)) return 'نام کاربری یا رمز عبور اشتباه است';
  if (error.code === 'email_not_confirmed') return 'حساب شما هنوز تأیید نشده است؛ با مدیر سیستم تماس بگیرید.';
  if (error.status === 429) return 'تعداد تلاش‌های ورود زیاد است؛ کمی بعد دوباره تلاش کنید.';
  if (error.code === 'unexpected_failure' || /database error/i.test(error.message)) return 'سرویس ورود در خواندن حساب خطا دارد؛ این خطا به معنی اشتباه بودن رمز نیست.';
  return 'ارتباط با سرویس ورود برقرار نشد؛ اتصال اینترنت را بررسی کنید و دوباره تلاش کنید.';
}