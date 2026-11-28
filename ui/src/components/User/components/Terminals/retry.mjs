export function retryDelay(attempt) {
  const base = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5));
  return Math.round(base * (0.8 + Math.random() * 0.2));
}

export function shouldRetryConnection(error) {
  if (error?.code === "ERR_CANCELED" || error?.name === "AbortError") return false;
  const status = error?.response?.status ?? error?.status;
  if (status) return status === 408 || status === 429 || status >= 500;
  return Boolean(error?.request || error?.code === "ERR_NETWORK" || error instanceof TypeError);
}
