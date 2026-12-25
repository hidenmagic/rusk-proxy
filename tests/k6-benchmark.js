// Rusk Proxy — k6 Load Testing Script
// Run: k6 run tests/k6-benchmark.js
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 50,
  duration: '30s',
  thresholds: {
    http_req_duration: ['p(95)<200', 'p(99)<500'],
    http_req_failed: ['rate<0.01'],
  },
};

const TARGET = __ENV.TARGET_URL || 'http://127.0.0.1:8080/';

export default function () {
  const res = http.get(TARGET, { redirects: 0 });
  check(res, {
    'status is 200 or 301': (r) => r.status === 200 || r.status === 301,
  });
  sleep(0.05);
}
