const request = require('supertest');
const app = require('./server');

describe('Threat Modeling Security Basics API', () => {
  let token;

  test('GET / returns 200', async () => {
    const response = await request(app).get('/');

    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(response.body.data.project).toBe('Threat Modeling Security Basics');
  });

  test('GET /examples returns 200', async () => {
    const response = await request(app).get('/examples');

    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(Array.isArray(response.body.data.examples)).toBe(true);
    expect(response.body.data.examples).toHaveLength(3);
  });

  test('Register succeeds', async () => {
    const response = await request(app)
      .post('/register')
      .send({
        name: 'Junior Analyst',
        email: 'analyst@example.com',
        password: 'Secret123!'
      });

    expect(response.status).toBe(201);
    expect(response.body.success).toBe(true);
    expect(response.body.data.user.email).toBe('analyst@example.com');
  });

  test('Login succeeds', async () => {
    const response = await request(app)
      .post('/login')
      .send({
        email: 'analyst@example.com',
        password: 'Secret123!'
      });

    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(typeof response.body.data.token).toBe('string');
    token = response.body.data.token;
  });

  test('/threat-model without token returns 401', async () => {
    const response = await request(app)
      .post('/threat-model')
      .send({
        systemName: 'EVOLEO Flow',
        asset: 'Accounting documents',
        trustBoundary: 'Frontend to API',
        threat: 'Unauthorized access',
        likelihood: 4,
        impact: 5,
        mitigation: 'Use JWT authentication and role-based authorization'
      });

    expect(response.status).toBe(401);
    expect(response.body.success).toBe(false);
  });

  test('/threat-model with token returns riskScore and riskLevel', async () => {
    const response = await request(app)
      .post('/threat-model')
      .set('Authorization', `Bearer ${token}`)
      .send({
        systemName: 'EVOLEO Flow',
        asset: 'Accounting documents',
        trustBoundary: 'Frontend to API',
        threat: 'Unauthorized access',
        likelihood: 4,
        impact: 5,
        mitigation: 'Use JWT authentication and role-based authorization'
      });

    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(response.body.data.riskScore).toBe(20);
    expect(response.body.data.riskLevel).toBe('High');
  });

  test('Unknown route returns 404', async () => {
    const response = await request(app).get('/no-such-route');

    expect(response.status).toBe(404);
    expect(response.body.success).toBe(false);
  });
});
