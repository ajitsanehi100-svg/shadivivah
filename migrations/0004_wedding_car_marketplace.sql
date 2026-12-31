-- Wedding car marketplace. Separate tables preserve the existing matrimonial schema.
CREATE TABLE IF NOT EXISTS wedding_car_owners (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  business_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  district TEXT NOT NULL,
  city TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '',
  document_url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','suspended')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wedding_car_owners_status_district ON wedding_car_owners(status,district);

CREATE TABLE IF NOT EXISTS wedding_vehicles (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES wedding_car_owners(user_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  vehicle_type TEXT NOT NULL,
  make_model TEXT NOT NULL,
  seats INTEGER NOT NULL,
  district TEXT NOT NULL,
  city TEXT NOT NULL,
  price_per_day REAL NOT NULL DEFAULT 0,
  price_per_km REAL NOT NULL DEFAULT 0,
  decoration_included INTEGER NOT NULL DEFAULT 0,
  description TEXT NOT NULL DEFAULT '',
  photo_url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','inactive','removed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wedding_vehicles_search ON wedding_vehicles(status,district,vehicle_type);

CREATE TABLE IF NOT EXISTS wedding_car_bookings (
  id TEXT PRIMARY KEY,
  vehicle_id TEXT NOT NULL REFERENCES wedding_vehicles(id),
  owner_user_id TEXT NOT NULL REFERENCES wedding_car_owners(user_id),
  customer_user_id TEXT NOT NULL REFERENCES users(id),
  wedding_date TEXT NOT NULL,
  district TEXT NOT NULL,
  city TEXT NOT NULL,
  venue TEXT NOT NULL DEFAULT '',
  hours INTEGER NOT NULL DEFAULT 1,
  payment_method TEXT NOT NULL CHECK(payment_method IN ('online','direct')),
  payment_status TEXT NOT NULL DEFAULT 'pending' CHECK(payment_status IN ('pending','paid','failed','refunded','pay_direct')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','confirmed','declined','completed','cancelled')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wedding_car_bookings_owner_date ON wedding_car_bookings(owner_user_id,wedding_date,status);
CREATE INDEX IF NOT EXISTS idx_wedding_car_bookings_customer ON wedding_car_bookings(customer_user_id,created_at);
