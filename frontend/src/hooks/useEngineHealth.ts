import { useState, useEffect, useRef, useCallback } from 'react';
import { apiService } from '../services/api';
import type { EngineState, HealthStatus } from '../types';

const MAX_RECOVERY_WINDOW_MS = 90_000; // 90 seconds startup recovery window
const REQUEST_TIMEOUT_MS = 15_000; // 15 seconds per-request timeout
const EARLY_WAKEUP_MS = 3_000; // After 3 seconds of waiting on initial check, show waking up
const BACKOFF_SCHEDULE = [3000, 4000, 5000, 6000, 8000, 10000]; // Incremental backoff in ms

export interface EngineHealthResult {
  engineState: EngineState;
  health: HealthStatus | null;
  retryAttempt: number;
  retry: () => void;
}

export function useEngineHealth(): EngineHealthResult {
  const [engineState, setEngineState] = useState<EngineState>('CHECKING');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [retryAttempt, setRetryAttempt] = useState<number>(0);

  const isMountedRef = useRef<boolean>(true);
  const inFlightRef = useRef<boolean>(false);
  const abortControllerRef = useRef<AbortController | null>(null);
  const retryTimerRef = useRef<number | null>(null);
  const earlyTimerRef = useRef<number | null>(null);
  const startTimeRef = useRef<number>(0);
  const attemptRef = useRef<number>(0);
  const runHealthCheckRef = useRef<() => void>(() => {});

  const cleanupTimers = () => {
    if (retryTimerRef.current !== null) {
      window.clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }
    if (earlyTimerRef.current !== null) {
      window.clearTimeout(earlyTimerRef.current);
      earlyTimerRef.current = null;
    }
  };

  const abortInFlight = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
  };

  const runHealthCheck = useCallback(async () => {
    if (!isMountedRef.current || inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    cleanupTimers();

    const controller = new AbortController();
    abortControllerRef.current = controller;

    // If still in CHECKING after EARLY_WAKEUP_MS, transition to WAKING_UP indicator
    earlyTimerRef.current = window.setTimeout(() => {
      if (isMountedRef.current && !controller.signal.aborted) {
        setEngineState((prev) => (prev === 'CHECKING' ? 'WAKING_UP' : prev));
      }
    }, EARLY_WAKEUP_MS);

    try {
      const data = await apiService.getHealth(controller.signal, REQUEST_TIMEOUT_MS);

      // Validate healthy response
      if (isMountedRef.current && data && typeof data === 'object' && data.status === 'healthy') {
        cleanupTimers();
        setHealth(data);
        setEngineState('ONLINE');
        inFlightRef.current = false;
        return;
      }
      throw new Error('Invalid or non-healthy engine response');
    } catch {
      // If component unmounted or aborted intentionally, stop
      if (!isMountedRef.current || controller.signal.aborted) {
        inFlightRef.current = false;
        return;
      }

      cleanupTimers();

      // Check overall recovery window
      const elapsed = Date.now() - startTimeRef.current;
      if (elapsed >= MAX_RECOVERY_WINDOW_MS) {
        setHealth(null);
        setEngineState('UNAVAILABLE');
        inFlightRef.current = false;
        return;
      }

      // Transition to WAKING_UP
      setEngineState('WAKING_UP');

      // Schedule next attempt with backoff
      const currentAttempt = attemptRef.current;
      const delay = BACKOFF_SCHEDULE[Math.min(currentAttempt, BACKOFF_SCHEDULE.length - 1)];
      attemptRef.current += 1;
      setRetryAttempt(attemptRef.current);

      inFlightRef.current = false;

      retryTimerRef.current = window.setTimeout(() => {
        if (isMountedRef.current) {
          runHealthCheckRef.current();
        }
      }, delay);
    }
  }, []);

  // Keep ref up to date
  useEffect(() => {
    runHealthCheckRef.current = runHealthCheck;
  }, [runHealthCheck]);

  const retry = useCallback(() => {
    cleanupTimers();
    abortInFlight();
    inFlightRef.current = false;
    startTimeRef.current = Date.now();
    attemptRef.current = 0;
    setRetryAttempt(0);
    setHealth(null);
    setEngineState('CHECKING');
    runHealthCheck();
  }, [runHealthCheck]);

  useEffect(() => {
    isMountedRef.current = true;
    startTimeRef.current = Date.now();
    attemptRef.current = 0;
    const timer = window.setTimeout(() => {
      runHealthCheck();
    }, 0);

    return () => {
      window.clearTimeout(timer);
      isMountedRef.current = false;
      cleanupTimers();
      abortInFlight();
    };
  }, [runHealthCheck]);

  return {
    engineState,
    health,
    retryAttempt,
    retry,
  };
}
