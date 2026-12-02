export function generateSharePassword() {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  return Array.from(crypto.getRandomValues(new Uint8Array(20)), byte => alphabet[byte & 63]).join("");
}

export function validSharePassword(value) {
  const length = Array.from(value).length;
  return length >= 4 && length <= 1024;
}
