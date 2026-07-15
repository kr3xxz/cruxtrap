import { useEffect, useCallback } from 'react';

export function useDeepLink(activeTab: string, onTabChange: (tab: string) => void) {
  useEffect(() => {
    const hash = window.location.hash.slice(1);
    if (hash) {
      const [tabId] = hash.split('?');
      onTabChange(tabId);
    }
  }, []);

  const setDeepLink = useCallback((tab: string) => {
    window.location.hash = tab;
  }, []);

  return setDeepLink;
}