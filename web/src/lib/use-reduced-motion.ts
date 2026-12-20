import { useSyncExternalStore } from 'react'

const QUERY = '(prefers-reduced-motion: reduce)'

const known = () => typeof window.matchMedia === 'function'

function subscribe(onChange: () => void) {
  if (!known()) return () => {}
  const mq = window.matchMedia(QUERY)
  mq.addEventListener('change', onChange)
  return () => mq.removeEventListener('change', onChange)
}

/** True when the visitor asked for less motion. Stands in for framer-motion's hook, which this app does not ship. */
export function useReducedMotion(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => known() && window.matchMedia(QUERY).matches,
    () => false,
  )
}
