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
