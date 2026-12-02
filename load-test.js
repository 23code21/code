// k6 load test script for code API
// Run: k6 run --env BASE_URL=https://code-regalyon.pages.dev load-test.js

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend, Counter } from 'k6/metrics';

export const options = {
  stages: [
    { duration: '2m', target: 10 },   // Ramp up
    { duration: '5m', target: 50 },   // Sustained load
    { duration: '2m', target: 100 },  // Stress
    { duration: '2m', target: 0 },    // Ramp down
  ],
  thresholds: {
    http_req_duration: ['p(95)<500', 'p(99)<1000'],
    http_req_failed: ['rate<0.01'],
    checks: ['rate>0.99'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8788';
const API_KEY = __ENV.API_KEY || '';

const authHeaders = {
  'Content-Type': 'application/json',
  ...(API_KEY ? { 'Authorization': `Bearer ${API_KEY}` } : {}),
};

// Custom metrics
const authLatency = new Trend('auth_latency');
const billingLatency = new Trend('billing_latency');
const teamLatency = new Trend('team_latency');
const errorRate = new Rate('errors');
const requestCount = new Counter('requests');

export function setup() {
  // Verify API is reachable
  const res = http.get(`${BASE_URL}/api/health`, { headers: authHeaders });
  check(res, { 'health check ok': (r) => r.status === 200 });
  return { baseUrl: BASE_URL };
}

export default function (data) {
  const baseUrl = data.baseUrl;
  
  // Test 1: Health check
  let res = http.get(`${baseUrl}/api/health`, { headers: authHeaders });
  check(res, { 'health 200': (r) => r.status === 200 });
  errorRate.add(res.status !== 200);
  requestCount.add(1);
  sleep(0.5);

  // Test 2: Auth flow (if API key provided)
  if (API_KEY) {
    res = http.get(`${baseUrl}/api/auth/me`, { headers: authHeaders });
    const authOk = check(res, { 'auth me 200': (r) => r.status === 200 });
    authLatency.add(res.timings.duration);
    errorRate.add(!authOk);
    requestCount.add(1);
    sleep(0.5);

    // Test 3: Billing endpoints
    res = http.get(`${baseUrl}/api/billing/plan`, { headers: authHeaders });
    check(res, { 'billing plan 200': (r) => r.status === 200 });
    billingLatency.add(res.timings.duration);
    requestCount.add(1);
    sleep(0.5);

    res = http.get(`${baseUrl}/api/billing/credits`, { headers: authHeaders });
    check(res, { 'billing credits 200': (r) => r.status === 200 });
    requestCount.add(1);
    sleep(0.5);

    res = http.get(`${baseUrl}/api/billing/activity?limit=10`, { headers: authHeaders });
    check(res, { 'billing activity 200': (r) => r.status === 200 });
    requestCount.add(1);
    sleep(0.5);

    // Test 4: Team endpoints
    res = http.get(`${baseUrl}/api/team/members`, { headers: authHeaders });
    check(res, { 'team members 200': (r) => r.status === 200 });
    teamLatency.add(res.timings.duration);
    requestCount.add(1);
    sleep(0.5);
  }

  // Test 5: Public pages (no auth)
  const pages = ['/', '/pricing', '/features', '/docs', '/login'];
  for (const page of pages) {
    res = http.get(`${baseUrl}${page}`);
    check(res, { [`page ${page} 200`]: (r) => r.status === 200 });
    errorRate.add(res.status !== 200);
    requestCount.add(1);
    sleep(0.2);
  }
}

export function teardown(data) {
  console.log('Load test completed');
}