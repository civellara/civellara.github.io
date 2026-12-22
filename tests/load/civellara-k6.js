import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '10s', target: 100 },
    { duration: '20s', target: 100 },
    { duration: '10s', target: 500 },
    { duration: '20s', target: 500 },
    { duration: '10s', target: 1000 },
    { duration: '20s', target: 1000 },
    { duration: '10s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<2000'],
  },
};

const BASE_URL = (__ENV.BASE_URL || 'https://agentcopilot-html.miaj66355.workers.dev').replace(/\/$/, '');

export default function () {
  const response = http.get(
    BASE_URL + '/api/marketplace/assets?category=website&limit=10',
    { headers: { Accept: 'application/json' }, tags: { endpoint: 'public-marketplace' } }
  );
  if (__VU === 1 && __ITER === 0) {
    console.log('First marketplace response:', response.status, response.body.slice(0, 500));
  }
  check(response, {
    'marketplace responds HTTP 200': (r) => r.status === 200,
    'marketplace returns JSON': (r) => (r.headers['Content-Type'] || '').includes('application/json'),
  });
  sleep(1);
}
