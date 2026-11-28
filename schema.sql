CREATE TABLE IF NOT EXISTS loan_applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  name TEXT,
  phone TEXT,
  email TEXT,
  dob TEXT,
  residence TEXT,
  amount REAL,
  term TEXT,
  purpose TEXT,
  income REAL,
  employment TEXT,
  surety_name TEXT,
  surety_phone TEXT,
  surety_address TEXT,
  surety_relation TEXT,
  collateral TEXT,
  approved_amount REAL,
  approved_amount_locked INTEGER NOT NULL DEFAULT 0,
  status TEXT DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS partnership_applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  name TEXT,
  phone TEXT,
  email TEXT,
  dob TEXT,
  residence TEXT,
  occupation TEXT,
  shares INTEGER,
  total_contribution REAL,
  payout TEXT,
  payment_method TEXT,
  reason TEXT,
  next_of_kin TEXT,
  status TEXT DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS capital_applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  name TEXT,
  phone TEXT,
  email TEXT,
  dob TEXT,
  business_name TEXT,
  business_stage TEXT,
  sector TEXT,
  location TEXT,
  business_description TEXT,
  problem_solved TEXT,
  target_customers TEXT,
  business_model TEXT,
  years_operating TEXT,
  monthly_revenue REAL DEFAULT 0,
  monthly_expenses REAL DEFAULT 0,
  capital_requested REAL DEFAULT 0,
  equity_offered TEXT,
  capital_use TEXT,
  assets TEXT,
  team TEXT,
  competition TEXT,
  traction TEXT,
  website TEXT,
  registration_status TEXT,
  investment_reason TEXT,
  additional_info TEXT,
  status TEXT DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS job_applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  full_name TEXT,
  date_of_birth TEXT,
  gender TEXT,
  nationality TEXT,
  phone TEXT,
  whatsapp TEXT,
  email TEXT,
  city TEXT,
  region TEXT,
  address TEXT,
  highest_qualification TEXT,
  field_of_study TEXT,
  institution TEXT,
  graduation_year TEXT,
  certifications TEXT,
  languages TEXT,
  digital_skills TEXT,
  employment_status TEXT,
  experience_level TEXT,
  years_experience TEXT,
  current_job TEXT,
  current_employer TEXT,
  experience_summary TEXT,
  preferred_role TEXT,
  job_category TEXT,
  preferred_location TEXT,
  work_mode TEXT,
  availability TEXT,
  salary_expectation REAL DEFAULT 0,
  skills TEXT,
  cv_link TEXT,
  reference TEXT,
  status TEXT DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS travel_applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  name TEXT,
  phone TEXT,
  email TEXT,
  origin TEXT,
  destination TEXT,
  travel_type TEXT,
  departure_date TEXT,
  details TEXT,
  status TEXT DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS job_posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  company TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  location TEXT NOT NULL,
  work_mode TEXT,
  employment_type TEXT,
  salary_range TEXT,
  description TEXT NOT NULL,
  requirements TEXT,
  contact_name TEXT NOT NULL,
  contact_email TEXT NOT NULL,
  contact_phone TEXT,
  status TEXT NOT NULL DEFAULT 'Open'
);

CREATE TABLE IF NOT EXISTS job_interests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  full_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT NOT NULL,
  preferred_role TEXT NOT NULL,
  job_category TEXT,
  preferred_location TEXT,
  work_mode TEXT,
  experience_level TEXT,
  skills TEXT,
  cv_link TEXT,
  consent_at TEXT,
  status TEXT NOT NULL DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS customer_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_iterations INTEGER NOT NULL DEFAULT 100000,
  session_version INTEGER NOT NULL DEFAULT 1,
  name TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  dob TEXT NOT NULL DEFAULT '',
  residence TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customer_application_refs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  application_type TEXT NOT NULL CHECK (application_type IN ('loan', 'capital', 'partnership')),
  application_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (application_type, application_id)
);

CREATE INDEX IF NOT EXISTS idx_customer_application_refs_user
ON customer_application_refs (user_id, created_at);

CREATE TABLE IF NOT EXISTS customer_application_slots (
  user_id INTEGER NOT NULL,
  application_type TEXT NOT NULL CHECK (application_type IN ('loan', 'capital', 'partnership')),
  application_id INTEGER,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, application_type)
);

CREATE TABLE IF NOT EXISTS account_auth_limits (
  action TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  attempts INTEGER NOT NULL,
  PRIMARY KEY (action, ip_hash)
);
