const express = require('express');
const swaggerUi = require('swagger-ui-express');
const YAML = require('yamljs');
const path = require('path');
const { Pool } = require('pg');
const app = express();
app.use(express.json());
const swaggerDocument = YAML.load(path.join(__dirname, 'openapi.yaml'));
app.use('/docs', swaggerUi.serve, swaggerUi.setup(swaggerDocument));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function initDb() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS accounts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        email varchar(320) UNIQUE NOT NULL,
        password_hash varchar(255) NOT NULL,
        full_name varchar(200) NOT NULL,
        role varchar(20) NOT NULL DEFAULT 'USER',
        email_confirmed boolean NOT NULL DEFAULT false,
        is_logged_in boolean NOT NULL DEFAULT false,
        is_blocked boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS products (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        title varchar(300) NOT NULL,
        price numeric(10,2) NOT NULL,
        stock_status varchar(20) NOT NULL DEFAULT 'IN_STOCK',
        quantity int NOT NULL DEFAULT 0
      );
      INSERT INTO accounts (email, password_hash, full_name, role, email_confirmed)
      VALUES ('admin@stroy.example', 'Admin12345!', 'Администратор', 'ADMIN', true)
      ON CONFLICT (email) DO NOTHING;
      INSERT INTO products (title, price, stock_status, quantity)
      VALUES ('Книга 1', 500.00, 'IN_STOCK', 10),
             ('Книга 2', 700.00, 'EXPECTED', 0)
      ON CONFLICT DO NOTHING;
    `);
    console.log('DB initialized');
  } catch (e) {
    console.error('DB init error:', e.message);
  }
}

// Middleware 429: ручной rate limiter
const requestCounts = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS = 30;

function rateLimit(req, res, next) {
  const key = req.ip || 'anonymous';
  const now = Date.now();
  const entry = requestCounts.get(key) || { count: 0, start: now };
  if (now - entry.start > WINDOW_MS) {
    entry.count = 0;
    entry.start = now;
  }
  entry.count++;
  requestCounts.set(key, entry);
  if (entry.count > MAX_REQUESTS) {
    return res.status(429).json({
      error: { code: 'TOO_MANY_REQUESTS', message: 'Слишком много запросов' }
    });
  }
  next();
}
app.use(rateLimit);

// Middleware 403: только ADMIN
async function requireAdmin(req, res, next) {
  const userId = req.headers['x-user-id'];
  if (!userId) return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  const result = await pool.query(
    'SELECT role FROM accounts WHERE id = $1 AND is_logged_in = true',
    [userId]
  );
  if (result.rows.length === 0) {
    return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  }
  if (result.rows[0].role !== 'ADMIN') {
    return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Доступ запрещён' } });
  }
  next();
}

// Регистрация
app.post('/api/v1/auth/register', async (req, res) => {
  try {
    const { email, password, fullName } = req.body;
    if (!email || !password || !fullName) {
      return res.status(400).json({ error: { code: 'VALIDATION_ERROR' } });
    }
    const result = await pool.query(
      `INSERT INTO accounts (email, password_hash, full_name, role)
       VALUES ($1, $2, $3, 'USER') RETURNING id, email`,
      [email.toLowerCase(), password, fullName]
    );
    res.status(201).json({ data: { accountId: result.rows[0].id, email: result.rows[0].email } });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: { code: 'EMAIL_ALREADY_EXISTS' } });
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: e.message } });
  }
});

// Подтверждение email
app.post('/api/v1/auth/confirm-email', async (req, res) => {
  const { email } = req.body;
  const result = await pool.query(
    'UPDATE accounts SET email_confirmed = true WHERE email = $1 RETURNING id',
    [email?.toLowerCase()]
  );
  if (result.rows.length === 0) return res.status(404).json({ error: { code: 'ACCOUNT_NOT_FOUND' } });
  res.json({ data: { emailConfirmed: true } });
});

// Вход
app.post('/api/v1/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const result = await pool.query(
    `SELECT id, email, full_name, role, email_confirmed, is_blocked
     FROM accounts WHERE email = $1 AND password_hash = $2`,
    [email?.toLowerCase(), password]
  );
  if (result.rows.length === 0) return res.status(401).json({ error: { code: 'INVALID_CREDENTIALS' } });
  const u = result.rows[0];
  if (!u.email_confirmed) return res.status(403).json({ error: { code: 'EMAIL_NOT_CONFIRMED' } });
  if (u.is_blocked) return res.status(403).json({ error: { code: 'ACCOUNT_BLOCKED' } });
  await pool.query('UPDATE accounts SET is_logged_in = true WHERE id = $1', [u.id]);
  res.json({ data: { id: u.id, email: u.email, fullName: u.full_name, role: u.role } });
});

// Выход
app.post('/api/v1/auth/logout', async (req, res) => {
  const userId = req.headers['x-user-id'];
  if (!userId) return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  const result = await pool.query(
    'UPDATE accounts SET is_logged_in = false WHERE id = $1 AND is_logged_in = true RETURNING id',
    [userId]
  );
  if (result.rows.length === 0) return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  res.json({ data: { loggedOut: true } });
});

// Профиль
app.get('/api/v1/account', async (req, res) => {
  const userId = req.headers['x-user-id'];
  if (!userId) return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  const result = await pool.query(
    'SELECT id, email, full_name, role, email_confirmed FROM accounts WHERE id = $1 AND is_logged_in = true',
    [userId]
  );
  if (result.rows.length === 0) return res.status(401).json({ error: { code: 'UNAUTHORIZED' } });
  const u = result.rows[0];
  res.json({
    data: {
      id: u.id,
      email: u.email,
      fullName: u.full_name,
      role: u.role,
      emailConfirmed: u.email_confirmed,
      apartmentId: null
    }
  });
});

// Список товаров (чтение из БД)
app.get('/api/v1/products', async (req, res) => {
  const result = await pool.query(
    'SELECT id, title, price, stock_status, quantity FROM products ORDER BY title LIMIT 50'
  );
  res.json({ data: result.rows });
});

// Создать товар (только ADMIN, запись в БД)
app.post('/api/v1/products', requireAdmin, async (req, res) => {
  const { title, price } = req.body;
  const result = await pool.query(
    `INSERT INTO products (title, price, stock_status, quantity)
     VALUES ($1, $2, 'IN_STOCK', 1) RETURNING id, title, price`,
    [title, price]
  );
  res.status(201).json({ data: result.rows[0] });
});

// Заблокировать пользователя (ADMIN)
app.post('/api/v1/admin/block/:id', requireAdmin, async (req, res) => {
  await pool.query('UPDATE accounts SET is_blocked = true WHERE id = $1', [req.params.id]);
  res.json({ data: { blocked: true } });
});

app.get('/', (req, res) => res.json({ status: 'ok' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', async () => {
  console.log(`Running on ${PORT}`);
  await initDb();
});
