import { useCallback, useEffect, useLayoutEffect, useState } from "react";

const useBrowserLayoutEffect = typeof window === "undefined" ? useEffect : useLayoutEffect;

export default function useNavigationPreference(user) {
  const [collapsed, setValue] = useState(null);
  const username = user?.username;
  const serverCollapsed = user?.preferences?.nav_collapsed === true;

  const setCollapsed = useCallback(value => {
    setValue(value);
  }, []);

  useBrowserLayoutEffect(() => {
    // Read before painting the workspace; the first server/client render stays
    // identical, so restoring this preference cannot cause hydration errors.
    if (username) {
      setCollapsed(serverCollapsed);
      return;
    }
    setValue(false);
  }, [username, serverCollapsed, setCollapsed]);

  return { collapsed: collapsed === true, ready: collapsed !== null, setCollapsed };
}
