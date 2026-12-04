const accountRedirects = {
  '/apply': 'apply.html',
  '/capital': 'capital.html',
  '/partner': 'partner.html',
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'GET' || request.method === 'HEAD') {
      const returnTarget = accountRedirects[url.pathname.replace(/\/+$/, '')];
      if (returnTarget) {
        const accountUrl = new URL('/account.html', url);
        accountUrl.searchParams.set('mode', 'register');
        accountUrl.searchParams.set('return', returnTarget);
        return Response.redirect(accountUrl.toString(), 302);
      }
    }

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    function json(data, status = 200) {
      return new Response(JSON.stringify(data), {
        status,
        headers: {
          ...corsHeaders,
          'Content-Type': 'application/json',
        },
      });
    }

    // ------------------------------------------------------------
    // AUTH HELPERS
    // ------------------------------------------------------------

    function base64UrlEncode(value) {
      return btoa(value)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
    }

    function base64UrlDecode(value) {
      const padded = value.replace(/-/g, '+').replace(/_/g, '/') +
        '='.repeat((4 - (value.length % 4)) % 4);
      return atob(padded);
    }

    async function hashPassword(password, salt, iterations = 100000) {
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: enc.encode(salt), iterations, hash: 'SHA-256' },
        key,
        256
      );
      return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
    }

    async function createJWT(payload, secret) {
      const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
      const body = base64UrlEncode(JSON.stringify({
        ...payload,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7
      }));
      const data = `${header}.${body}`;
      const key = await crypto.subtle.importKey(
        'raw', new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
      );
      const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
      return `${data}.${base64UrlEncode(String.fromCharCode(...new Uint8Array(sig)))}`;
    }

    async function verifyJWT(token, secret) {
      try {
        if (!token || !secret) return false;
        const parts = token.split('.');
        if (parts.length !== 3) return false;

        const [encodedHeader, encodedPayload, encodedSignature] = parts;
        const header = JSON.parse(base64UrlDecode(encodedHeader));
        const payload = JSON.parse(base64UrlDecode(encodedPayload));

        if (header.alg !== 'HS256' || header.typ !== 'JWT') return false;
        if (!payload.exp || Number(payload.exp) < Math.floor(Date.now() / 1000)) return false;

        const key = await crypto.subtle.importKey(
          'raw', new TextEncoder().encode(secret),
          { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
        );
        const signature = Uint8Array.from(base64UrlDecode(encodedSignature), (c) => c.charCodeAt(0));
        const valid = await crypto.subtle.verify(
          'HMAC', key, signature,
          new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`)
        );
        return valid ? payload : false;
      } catch (error) {
        console.log('JWT verification failed:', error.message);
        return false;
      }
    }

    async function isAuthorized(request) {
      const authHeader = request.headers.get('Authorization') || '';
      if (!authHeader.toLowerCase().startsWith('bearer ')) return false;
      const token = authHeader.slice(7).trim();
      if (!token) return false;

      // Backward compatibility for the current admin page.
      if (env.ADMIN_TOKEN && token === env.ADMIN_TOKEN) return true;

      const claims = await verifyJWT(token, env.ADMIN_JWT_SECRET);
      return Boolean(claims && claims.sub === 'admin' && claims.role === 'administrator');
    }

    async function getAccountClaims(request) {
      const authHeader = request.headers.get('Authorization') || '';
      if (!authHeader.toLowerCase().startsWith('bearer ')) return null;
      const token = authHeader.slice(7).trim();
      const claims = await verifyJWT(token, env.ACCOUNT_JWT_SECRET);
      if (!claims || claims.role !== 'customer' || !Number.isInteger(Number(claims.sub))) {
        return null;
      }
      const account = await env.DB.prepare(
        'SELECT id, session_version FROM customer_accounts WHERE id = ?'
      ).bind(Number(claims.sub)).first();
      return account && Number(claims.version || 1) === Number(account.session_version || 1) ? claims : null;
    }

    async function checkAccountRateLimit(request, action, limit, identity = '') {
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(identity ? ip + '\n' + identity : ip));
      const key = [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join('');
      const now = Math.floor(Date.now() / 1000);
      const row = await env.DB.prepare(`
        INSERT INTO account_auth_limits (action, ip_hash, window_start, attempts)
        VALUES (?, ?, ?, 1)
        ON CONFLICT (action, ip_hash) DO UPDATE SET
          attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END,
          window_start = CASE WHEN window_start <= ? THEN excluded.window_start ELSE window_start END
        RETURNING attempts
      `).bind(action, key, now, now - 900, now - 900).first();
      if (now % 300 === 0) {
        await env.DB.prepare('DELETE FROM account_auth_limits WHERE window_start < ?').bind(now - 86400).run();
      }
      return Number(row && row.attempts) <= limit;
    }

    const applicationTableByType = {
      loan: 'loan_applications',
      capital: 'capital_applications',
      partnership: 'partnership_applications',
    };

    async function reserveApplicationSlot(userId, type) {
      const staleBefore = new Date(Date.now() - 10 * 60 * 1000).toISOString();
      await env.DB.prepare(`
        DELETE FROM customer_application_slots
        WHERE user_id = ? AND application_type = ? AND application_id IS NULL AND created_at < ?
      `).bind(userId, type, staleBefore).run();
      const result = await env.DB.prepare(`
        INSERT INTO customer_application_slots (user_id, application_type, application_id, created_at)
        VALUES (?, ?, NULL, ?)
        ON CONFLICT (user_id, application_type) DO NOTHING
      `).bind(userId, type, new Date().toISOString()).run();
      return Number(result.meta.changes) > 0;
    }

    async function finishApplicationSlot(userId, type, applicationId, profileUpdates) {
      const table = applicationTableByType[type];
      if (!table) throw new Error('Unknown application type.');
      try {
        const statements = [
          env.DB.prepare(`
          INSERT INTO customer_application_refs (user_id, application_type, application_id, created_at)
          VALUES (?, ?, ?, ?)
          `).bind(userId, type, applicationId, new Date().toISOString()),
          env.DB.prepare(`
          UPDATE customer_application_slots SET application_id = ?
          WHERE user_id = ? AND application_type = ? AND application_id IS NULL
          `).bind(applicationId, userId, type),
        ];
        if (profileUpdates) {
          statements.push(env.DB.prepare(`
            UPDATE customer_accounts
            SET dob = CASE WHEN ? <> '' THEN ? ELSE dob END,
                residence = CASE WHEN ? <> '' THEN ? ELSE residence END
            WHERE id = ?
          `).bind(
            profileUpdates.dob, profileUpdates.dob,
            profileUpdates.residence, profileUpdates.residence,
            userId
          ));
        }
        const results = await env.DB.batch(statements);
        if (!Number(results[1].meta.changes)) throw new Error('Application slot could not be finalized.');
      } catch (error) {
        await env.DB.batch([
          env.DB.prepare('DELETE FROM customer_application_refs WHERE application_type = ? AND application_id = ?')
            .bind(type, applicationId),
          env.DB.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(applicationId),
          env.DB.prepare('DELETE FROM customer_application_slots WHERE user_id = ? AND application_type = ?')
            .bind(userId, type),
        ]);
        throw error;
      }
    }

    function normalizePhone(phone) {
      return String(phone || '').replace(/[^\d]/g, '');
    }

    const TEMPLATE_MAP = {
      loan_applications: {
        'Under Review': 'loan_under_review',
        'Approved': 'loan_approved',
        'Rejected': 'loan_rejected',
        'Disbursed': 'loan_disbursed',
      },

      partnership_applications: {
        'Under Review': 'partnership_review',
        'Approved': 'partnership_approved',
        'Rejected': 'partnership_rejected',
      },

      capital_applications: {
        'Under Review': 'capital_under_review',
        'Approved': 'capital_approved',
        'Rejected': 'capital_rejected',
      },
    };

    async function sendWhatsAppTemplate(phone, templateName, params) {
      if (!env.WHATSAPP_TOKEN || !env.WHATSAPP_PHONE_NUMBER_ID) {
        console.log(
          'WhatsApp credentials not configured yet, skipping send.'
        );
        return { skipped: true };
      }

      const whatsappUrl =
        'https://graph.facebook.com/v20.0/' +
        env.WHATSAPP_PHONE_NUMBER_ID +
        '/messages';

      const body = {
        messaging_product: 'whatsapp',
        to: normalizePhone(phone),
        type: 'template',
        template: {
          name: templateName,
          language: { code: 'en' },
          components: [
            {
              type: 'body',
              parameters: params.map((p) => ({
                type: 'text',
                text: String(p),
              })),
            },
          ],
        },
      };

      const res = await fetch(whatsappUrl, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + env.WHATSAPP_TOKEN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      });

      const result = await res.json();

      if (!res.ok) {
        console.log(
          'WhatsApp send failed:',
          JSON.stringify(result)
        );
      }

      return result;
    }

    try {
      /*
       * ============================================================
       * ADMIN: LOGIN
       * ============================================================
       */

      if (url.pathname === '/api/admin/login' && request.method === 'POST') {
        const data = await request.json();
        const password = String(data.password || '');

        if (!env.ADMIN_PASSWORD_HASH || !env.ADMIN_PASSWORD_SALT || !env.ADMIN_JWT_SECRET) {
          return json({ error: 'Admin authentication is not configured on the Worker.' }, 500);
        }

        if (!password) {
          return json({ error: 'Password is required.' }, 400);
        }

        const suppliedHash = await hashPassword(password, env.ADMIN_PASSWORD_SALT);
        if (suppliedHash !== env.ADMIN_PASSWORD_HASH) {
          return json({ error: 'Invalid password.' }, 401);
        }

        const token = await createJWT(
          { sub: 'admin', role: 'administrator' },
          env.ADMIN_JWT_SECRET
        );

        return json({ success: true, token, expiresIn: 604800 });
      }

      /*
       * ============================================================
      * APPLICATION TABLES
       * ============================================================
       */

      await env.DB.prepare(`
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
          approved_amount_locked INTEGER NOT NULL DEFAULT 0,
          status TEXT DEFAULT 'New'
        )
      `).run();

      for (const [column, definition] of Object.entries({
        surety_name: 'TEXT',
        surety_phone: 'TEXT',
        surety_address: 'TEXT',
        surety_relation: 'TEXT',
        approved_amount: 'REAL',
        approved_amount_locked: 'INTEGER NOT NULL DEFAULT 0',
      })) {
        try {
          await env.DB.prepare(
            `ALTER TABLE loan_applications ADD COLUMN ${column} ${definition}`
          ).run();
        } catch (error) {
          if (!String(error.message || '').toLowerCase().includes('duplicate column')) throw error;
        }
      }

      // Treat existing disbursed loans as locked as well as future ones.
      await env.DB.prepare(`
        UPDATE loan_applications SET approved_amount_locked = 1
        WHERE lower(trim(coalesce(status, ''))) = 'disbursed' AND approved_amount_locked = 0
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS capital_applications (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at TEXT,
          name TEXT,
          phone TEXT,
          email TEXT,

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
        )
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      await env.DB.prepare(`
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
        )
      `).run();

      // Upgrade databases created before password iteration counts were stored.
      try {
        await env.DB.prepare('ALTER TABLE customer_accounts ADD COLUMN password_iterations INTEGER NOT NULL DEFAULT 100000').run();
      } catch (error) {
        if (!String(error.message || '').toLowerCase().includes('duplicate column')) throw error;
      }

      try {
        await env.DB.prepare('ALTER TABLE customer_accounts ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1').run();
      } catch (error) {
        if (!String(error.message || '').toLowerCase().includes('duplicate column')) throw error;
      }

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS account_auth_limits (
          action TEXT NOT NULL,
          ip_hash TEXT NOT NULL,
          window_start INTEGER NOT NULL,
          attempts INTEGER NOT NULL,
          PRIMARY KEY (action, ip_hash)
        )
      `).run();

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS customer_application_refs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          application_type TEXT NOT NULL CHECK (application_type IN ('loan', 'capital', 'partnership')),
          application_id INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE (application_type, application_id)
        )
      `).run();

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS customer_application_slots (
          user_id INTEGER NOT NULL,
          application_type TEXT NOT NULL CHECK (application_type IN ('loan', 'capital', 'partnership')),
          application_id INTEGER,
          created_at TEXT NOT NULL,
          PRIMARY KEY (user_id, application_type)
        )
      `).run();

      // Preserve the one-active-application rule for accounts and submissions that predate these slots.
      await env.DB.prepare(`
        INSERT OR IGNORE INTO customer_application_slots (user_id, application_type, application_id, created_at)
        SELECT r.user_id, r.application_type, r.application_id, r.created_at
        FROM customer_application_refs r
        JOIN loan_applications l ON r.application_type = 'loan' AND l.id = r.application_id
        WHERE lower(trim(coalesce(l.status, 'new'))) NOT IN ('rejected', 'disbursed')
        UNION ALL
        SELECT r.user_id, r.application_type, r.application_id, r.created_at
        FROM customer_application_refs r
        JOIN capital_applications c ON r.application_type = 'capital' AND c.id = r.application_id
        WHERE lower(trim(coalesce(c.status, 'new'))) NOT IN ('rejected', 'disbursed')
        UNION ALL
        SELECT r.user_id, r.application_type, r.application_id, r.created_at
        FROM customer_application_refs r
        JOIN partnership_applications p ON r.application_type = 'partnership' AND p.id = r.application_id
        WHERE lower(trim(coalesce(p.status, 'new'))) NOT IN ('rejected', 'disbursed')
      `).run();

      await env.DB.prepare(`
        CREATE INDEX IF NOT EXISTS idx_customer_application_refs_user
        ON customer_application_refs (user_id, created_at)
      `).run();

      /*
       * ============================================================
       * CUSTOMER ACCOUNTS
       * ============================================================
       */

      if (url.pathname === '/api/admin/accounts' && request.method === 'GET') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const { results } = await env.DB.prepare(`
          SELECT a.id, a.email, a.name, a.phone, a.dob, a.residence, a.created_at,
            COUNT(r.id) AS application_count
          FROM customer_accounts a
          LEFT JOIN customer_application_refs r ON r.user_id = a.id
          GROUP BY a.id
          ORDER BY a.created_at DESC
        `).all();
        return json(results);
      }

      if (url.pathname === '/api/admin/account' && request.method === 'GET') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const accountId = Number(url.searchParams.get('id'));
        const email = String(url.searchParams.get('email') || '').trim().toLowerCase();
        if ((!Number.isSafeInteger(accountId) || accountId < 1) && !email) {
          return json({ error: 'An account id or applicant email is required.' }, 400);
        }
        const account = await env.DB.prepare(`
          SELECT id, email, name, phone, dob, residence, created_at
          FROM customer_accounts WHERE (? > 0 AND id = ?) OR lower(email) = ? LIMIT 1
        `).bind(Number.isSafeInteger(accountId) && accountId > 0 ? accountId : 0, Number.isSafeInteger(accountId) && accountId > 0 ? accountId : 0, email).first();
        const applicantEmail = String((account && account.email) || email).trim().toLowerCase();
        if (!applicantEmail) return json({ error: 'Applicant not found.' }, 404);
        const applicationQueries = await Promise.all([
          env.DB.prepare(`SELECT 'Loan' AS type, 'loan_applications' AS table_name, id, created_at, status, amount AS value, approved_amount, term, name, phone, email FROM loan_applications WHERE lower(email) = ?`).bind(applicantEmail).all(),
          env.DB.prepare(`SELECT 'Capital' AS type, 'capital_applications' AS table_name, id, created_at, status, capital_requested AS value, name, phone, email FROM capital_applications WHERE lower(email) = ?`).bind(applicantEmail).all(),
          env.DB.prepare(`SELECT 'Partnership' AS type, 'partnership_applications' AS table_name, id, created_at, status, total_contribution AS value, name, phone, email FROM partnership_applications WHERE lower(email) = ?`).bind(applicantEmail).all(),
          env.DB.prepare(`SELECT 'Job' AS type, 'job_applications' AS table_name, id, created_at, status, salary_expectation AS value, full_name AS name, phone, email FROM job_applications WHERE lower(email) = ?`).bind(applicantEmail).all(),
          env.DB.prepare(`SELECT 'Career interest' AS type, 'job_interests' AS table_name, id, created_at, status, NULL AS value, full_name AS name, phone, email FROM job_interests WHERE lower(email) = ?`).bind(applicantEmail).all(),
          env.DB.prepare(`SELECT 'Travel' AS type, 'travel_applications' AS table_name, id, created_at, status, NULL AS value, name, phone, email FROM travel_applications WHERE lower(email) = ?`).bind(applicantEmail).all(),
        ]);
        const applications = applicationQueries.flatMap((query) => query.results || [])
          .sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
        const firstApplication = applications[0] || null;
        if (!account && !firstApplication) return json({ error: 'Applicant not found.' }, 404);
        return json({ account, applicant: firstApplication, applications });
      }

      if (url.pathname === '/api/admin/accounts/reset-password' && request.method === 'POST') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const data = await request.json();
        const accountId = Number(data.id);
        if (!Number.isSafeInteger(accountId) || accountId < 1) return json({ error: 'A valid account id is required.' }, 400);
        const account = await env.DB.prepare('SELECT id FROM customer_accounts WHERE id = ?').bind(accountId).first();
        if (!account) return json({ error: 'Account not found.' }, 404);
        const bytes = crypto.getRandomValues(new Uint8Array(18));
        const temporaryPassword = 'GS-' + Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
        const salt = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
        const passwordHash = await hashPassword(temporaryPassword, salt);
        await env.DB.prepare(`
          UPDATE customer_accounts SET password_hash = ?, password_salt = ?, password_iterations = 100000,
            session_version = session_version + 1
          WHERE id = ?
        `).bind(passwordHash, salt, accountId).run();
        return json({ success: true, temporary_password: temporaryPassword });
      }

      if (url.pathname === '/api/admin/accounts/delete' && request.method === 'POST') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const data = await request.json();
        const accountId = Number(data.id);
        if (!Number.isSafeInteger(accountId) || accountId < 1) {
          return json({ error: 'A valid account id is required.' }, 400);
        }

        const account = await env.DB.prepare(
          'SELECT id FROM customer_accounts WHERE id = ?'
        ).bind(accountId).first();
        if (!account) return json({ error: 'Account not found.' }, 404);

        await env.DB.batch([
          env.DB.prepare('DELETE FROM customer_application_refs WHERE user_id = ?').bind(accountId),
          env.DB.prepare('DELETE FROM customer_application_slots WHERE user_id = ?').bind(accountId),
          env.DB.prepare('DELETE FROM customer_accounts WHERE id = ?').bind(accountId)
        ]);
        return json({
          success: true,
          message: 'Account deleted. Submitted applications remain in the admin dashboard.',
        });
      }

      if (url.pathname === '/api/account/register' && request.method === 'POST') {
        if (!env.ACCOUNT_JWT_SECRET) {
          return json({ error: 'Customer account authentication is not configured on the Worker.' }, 500);
        }
        if (!(await checkAccountRateLimit(request, 'register', 5))) {
          return json({ error: 'Too many account creation attempts. Please try again in 15 minutes.' }, 429);
        }

        const data = await request.json();
        const email = String(data.email || '').trim().toLowerCase();
        const password = String(data.password || '');
        const name = String(data.name || '').trim();
        const phone = String(data.phone || '').trim();

        if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({ error: 'Enter a valid email address.' }, 400);
        }
        if (password.length < 10 || password.length > 128) {
          return json({ error: 'Password must be between 10 and 128 characters.' }, 400);
        }
        if (!name) {
          return json({ error: 'Your name is required.' }, 400);
        }
        if (name.length > 120 || email.length > 254 || phone.length > 40) {
          return json({ error: 'One or more account fields are too long.' }, 400);
        }

        const salt = Array.from(crypto.getRandomValues(new Uint8Array(16)))
          .map((value) => value.toString(16).padStart(2, '0'))
          .join('');
        // Cloudflare Workers Web Crypto rejects PBKDF2 counts above 100,000.
        const passwordIterations = 100000;
        const passwordHash = await hashPassword(password, salt, passwordIterations);
        const result = await env.DB.prepare(`
          INSERT OR IGNORE INTO customer_accounts (email, password_hash, password_salt, password_iterations, name, phone, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).bind(email, passwordHash, salt, passwordIterations, name, phone, new Date().toISOString()).run();

        if (!result.meta.changes) {
          return json({ error: 'An account with this email already exists.' }, 409);
        }

        const account = await env.DB.prepare(
          'SELECT id, email, name, phone, dob, residence FROM customer_accounts WHERE email = ?'
        ).bind(email).first();
        const token = await createJWT(
          { sub: String(account.id), role: 'customer', version: 1 },
          env.ACCOUNT_JWT_SECRET
        );
        return json({ success: true, token, account });
      }

      if (url.pathname === '/api/account/login' && request.method === 'POST') {
        if (!env.ACCOUNT_JWT_SECRET) {
          return json({ error: 'Customer account authentication is not configured on the Worker.' }, 500);
        }
        if (!(await checkAccountRateLimit(request, 'login', 10))) {
          return json({ error: 'Too many sign-in attempts. Please try again in 15 minutes.' }, 429);
        }

        const data = await request.json();
        const email = String(data.email || '').trim().toLowerCase();
        const password = String(data.password || '');
        if (password.length > 128) {
          return json({ error: 'Invalid email or password.' }, 401);
        }
        const account = await env.DB.prepare(`
          SELECT id, email, password_hash, password_salt, password_iterations, session_version, name, phone, dob, residence
          FROM customer_accounts WHERE email = ?
        `).bind(email).first();

        if (!account || !password ||
            await hashPassword(password, account.password_salt, account.password_iterations || 100000) !== account.password_hash) {
          return json({ error: 'Invalid email or password.' }, 401);
        }

        const token = await createJWT(
          { sub: String(account.id), role: 'customer', version: Number(account.session_version || 1) },
          env.ACCOUNT_JWT_SECRET
        );
        delete account.password_hash;
        delete account.password_salt;
        delete account.password_iterations;
        delete account.session_version;
        return json({ success: true, token, account });
      }

      if (url.pathname === '/api/account/password-reset' && request.method === 'POST') {
        if (!env.ACCOUNT_JWT_SECRET) {
          return json({ error: 'Customer account authentication is not configured on the Worker.' }, 500);
        }
        if (!(await checkAccountRateLimit(request, 'password-reset', 5))) {
          return json({ error: 'Too many password reset attempts. Please try again in 15 minutes.' }, 429);
        }

        const data = await request.json();
        const email = String(data.email || '').trim().toLowerCase();
        const password = String(data.password || '');
        if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({ error: 'Enter a valid email address.' }, 400);
        }
        if (password.length < 10 || password.length > 128) {
          return json({ error: 'Password must be between 10 and 128 characters.' }, 400);
        }
        if (!(await checkAccountRateLimit(request, 'password-reset-email', 3, email))) {
          return json({ error: 'Too many reset attempts for this email. Please try again in 15 minutes.' }, 429);
        }

        const account = await env.DB.prepare(
          'SELECT id FROM customer_accounts WHERE email = ?'
        ).bind(email).first();
        if (!account) return json({ error: 'No account was found for that email address.' }, 404);

        const salt = Array.from(crypto.getRandomValues(new Uint8Array(16)))
          .map((value) => value.toString(16).padStart(2, '0'))
          .join('');
        const passwordHash = await hashPassword(password, salt);
        await env.DB.prepare(`
          UPDATE customer_accounts
          SET password_hash = ?, password_salt = ?, password_iterations = 100000,
            session_version = session_version + 1
          WHERE id = ?
        `).bind(passwordHash, salt, account.id).run();
        return json({ success: true, message: 'Password updated. Sign in with your new password.' });
      }

      if (url.pathname === '/api/account/profile' && request.method === 'GET') {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in to access your account.' }, 401);
        const account = await env.DB.prepare(
          'SELECT id, email, name, phone, dob, residence FROM customer_accounts WHERE id = ?'
        ).bind(Number(claims.sub)).first();
        if (!account) return json({ error: 'Account not found.' }, 404);
        return json(account);
      }

      if (url.pathname === '/api/account/profile' && request.method === 'POST') {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in to access your account.' }, 401);
        const data = await request.json();
        const name = String(data.name || '').trim();
        const phone = String(data.phone || '').trim();
        const dob = String(data.dob || '').trim();
        const residence = String(data.residence || '').trim();

        if (!name) return json({ error: 'Your name is required.' }, 400);
        if (name.length > 120 || phone.length > 40 || dob.length > 20 || residence.length > 240) {
          return json({ error: 'One or more profile fields are too long.' }, 400);
        }

        await env.DB.prepare(`
          UPDATE customer_accounts SET name = ?, phone = ?, dob = ?, residence = ?
          WHERE id = ?
        `).bind(name, phone, dob, residence, Number(claims.sub)).run();
        const account = await env.DB.prepare(
          'SELECT id, email, name, phone, dob, residence FROM customer_accounts WHERE id = ?'
        ).bind(Number(claims.sub)).first();
        if (!account) return json({ error: 'Account not found.' }, 404);
        return json({ success: true, account });
      }

      if (url.pathname === '/api/account/applications' && request.method === 'GET') {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in to access your applications.' }, 401);
        const { results } = await env.DB.prepare(`
          SELECT 'loan' AS type, a.id, a.created_at, a.status, a.amount AS value,
            a.approved_amount AS approved_value, a.term AS term
          FROM customer_application_refs r
          JOIN loan_applications a ON a.id = r.application_id
          WHERE r.user_id = ? AND r.application_type = 'loan'
          UNION ALL
          SELECT 'capital' AS type, a.id, a.created_at, a.status, a.capital_requested AS value,
            NULL AS approved_value, NULL AS term
          FROM customer_application_refs r
          JOIN capital_applications a ON a.id = r.application_id
          WHERE r.user_id = ? AND r.application_type = 'capital'
          UNION ALL
          SELECT 'partnership' AS type, a.id, a.created_at, a.status, a.total_contribution AS value,
            NULL AS approved_value, NULL AS term
          FROM customer_application_refs r
          JOIN partnership_applications a ON a.id = r.application_id
          WHERE r.user_id = ? AND r.application_type = 'partnership'
          ORDER BY 3 DESC
        `).bind(Number(claims.sub), Number(claims.sub), Number(claims.sub)).all();
        return json(results);
      }

      /*
       * ============================================================
       * PUBLIC: CAPITAL / INVESTMENT APPLICATION
       * ============================================================
       */

      if (
        url.pathname === '/api/capital' &&
        request.method === 'POST'
      ) {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in before submitting a capital application.' }, 401);
        const userId = Number(claims.sub);
        if (!(await reserveApplicationSlot(userId, 'capital'))) {
          return json({ error: 'You already have an active capital application. You can apply again after it is rejected or disbursed.' }, 409);
        }
        const data = await request.json();

        const result = await env.DB.prepare(`
          INSERT INTO capital_applications (
            created_at,
            name,
            phone,
            email,
            business_name,
            business_stage,
            sector,
            location,
            business_description,
            problem_solved,
            target_customers,
            business_model,
            years_operating,
            monthly_revenue,
            monthly_expenses,
            capital_requested,
            equity_offered,
            capital_use,
            assets,
            team,
            competition,
            traction,
            website,
            registration_status,
            investment_reason,
            additional_info,
            status
          )
          VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, 'New'
          )
        `).bind(
          new Date().toISOString(),

          data.name || '',
          data.phone || '',
          data.email || '',

          data.businessName || '',
          data.businessStage || '',
          data.sector || '',
          data.location || '',

          data.businessDescription || '',
          data.problemSolved || '',
          data.targetCustomers || '',
          data.businessModel || '',

          data.yearsOperating || '',
          Number(data.monthlyRevenue || 0),
          Number(data.monthlyExpenses || 0),

          Number(data.capitalRequested || 0),
          data.equityOffered || '',
          data.capitalUse || '',

          data.assets || '',
          data.team || '',
          data.competition || '',
          data.traction || '',
          data.website || '',

          data.registrationStatus || '',
          data.investmentReason || '',
          data.additionalInfo || ''
        ).run();

        await finishApplicationSlot(userId, 'capital', result.meta.last_row_id);

        return json({
          success: true,
          message: 'Capital application received successfully',
        });
      }

      /*
       * ============================================================
       * PUBLIC: LOAN APPLICATION
       * ============================================================
       */

      if (
        url.pathname === '/api/apply' &&
        request.method === 'POST'
      ) {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in before submitting a loan application.' }, 401);
        const userId = Number(claims.sub);
        const data = await request.json();
        const profileUpdates = {
          dob: String(data.dob || '').trim(),
          residence: String(data.residence || '').trim(),
        };
        if (profileUpdates.dob.length > 20 || profileUpdates.residence.length > 240) {
          return json({ error: 'Date of birth or residence is too long.' }, 400);
        }
        if (!(await reserveApplicationSlot(userId, 'loan'))) {
          return json({ error: 'You already have an active loan application. You can apply again after it is rejected or disbursed.' }, 409);
        }

        const result = await env.DB.prepare(`
          INSERT INTO loan_applications (
            created_at,
            name,
            phone,
            email,
            dob,
            residence,
            amount,
            term,
            purpose,
            income,
            employment,
            surety_name,
            surety_phone,
            surety_address,
            surety_relation,
            collateral,
            status
          )
          VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, 'New'
          )
        `).bind(
          new Date().toISOString(),

          data.name || '',
          data.phone || '',
          data.email || '',
          data.dob || '',
          data.residence || '',

          Number(data.amount || 0),
          data.term || '',
          data.purpose || '',

          Number(data.income || 0),
          data.employment || '',

          data.suretyName || '',
          data.suretyPhone || '',
          data.suretyAddress || '',
          data.suretyRelation || '',

          data.collateral || ''
        ).run();

        await finishApplicationSlot(userId, 'loan', result.meta.last_row_id, profileUpdates);

        return json({
          success: true,
          message: 'Loan application received successfully',
        });
      }

      /*
       * ============================================================
       * PUBLIC: PARTNERSHIP APPLICATION
       * ============================================================
       */

      if (
        url.pathname === '/api/partner' &&
        request.method === 'POST'
      ) {
        const claims = await getAccountClaims(request);
        if (!claims) return json({ error: 'Sign in before submitting a partnership application.' }, 401);
        const userId = Number(claims.sub);
        const data = await request.json();
        const profileUpdates = {
          dob: String(data.dob || '').trim(),
          residence: String(data.residence || '').trim(),
        };
        if (profileUpdates.dob.length > 20 || profileUpdates.residence.length > 240) {
          return json({ error: 'Date of birth or residence is too long.' }, 400);
        }
        if (!(await reserveApplicationSlot(userId, 'partnership'))) {
          return json({ error: 'You already have an active partnership application. You can apply again after it is rejected or disbursed.' }, 409);
        }

        const result = await env.DB.prepare(`
          INSERT INTO partnership_applications (
            created_at,
            name,
            phone,
            email,
            dob,
            residence,
            occupation,
            shares,
            total_contribution,
            payout,
            payment_method,
            reason,
            next_of_kin,
            status
          )
          VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New'
          )
        `).bind(
          new Date().toISOString(),

          data.name || '',
          data.phone || '',
          data.email || '',
          data.dob || '',
          data.residence || '',
          data.occupation || '',

          Number(data.shares || 0),
          Number(data.totalContribution || 0),

          data.payout || '',
          data.paymentMethod || '',
          data.reason || '',
          data.nextOfKin || ''
        ).run();

        await finishApplicationSlot(userId, 'partnership', result.meta.last_row_id, profileUpdates);

        return json({
          success: true,
          message: 'Partnership application received successfully',
        });
      }

      /*
       * ============================================================
       * PUBLIC: JOB APPLICATION
       * ============================================================
       */

      if (
        url.pathname === '/api/jobs' &&
        request.method === 'POST'
      ) {
        const data = await request.json();

        await env.DB.prepare(`
          INSERT INTO job_applications (
            created_at, full_name, date_of_birth, gender, nationality,
            phone, whatsapp, email, city, region, address,
            highest_qualification, field_of_study, institution, graduation_year,
            certifications, languages, digital_skills, employment_status,
            experience_level, years_experience, current_job, current_employer,
            experience_summary, preferred_role, job_category, preferred_location,
            work_mode, availability, salary_expectation, skills, cv_link, reference,
            status
          ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New'
          )
        `).bind(
          new Date().toISOString(),
          data.fullName || '',
          data.dateOfBirth || '',
          data.gender || '',
          data.nationality || '',
          data.phone || '',
          data.whatsapp || '',
          data.email || '',
          data.city || '',
          data.region || '',
          data.address || '',
          data.highestQualification || '',
          data.fieldOfStudy || '',
          data.institution || '',
          data.graduationYear || '',
          data.certifications || '',
          data.languages || '',
          data.digitalSkills || '',
          data.employmentStatus || '',
          data.experienceLevel || '',
          data.yearsExperience || '',
          data.currentJob || '',
          data.currentEmployer || '',
          data.experienceSummary || '',
          data.preferredRole || '',
          data.jobCategory || '',
          data.preferredLocation || '',
          data.workMode || '',
          data.availability || '',
          Number(data.salaryExpectation || 0),
          data.skills || '',
          data.cvLink || '',
          data.reference || ''
        ).run();

        return json({ success: true, message: 'Job application received successfully' });
      }

      if (url.pathname === '/api/jobs/listings' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          "SELECT id, created_at, company, title, category, location, work_mode, employment_type, salary_range, description, requirements FROM job_posts WHERE status = 'Open' ORDER BY id DESC LIMIT 100"
        ).all();
        return json(results);
      }

      if (url.pathname === '/api/jobs/listings' && request.method === 'POST') {
        const data = await request.json();
        if (!data.company || !data.title || !data.category || !data.location || !data.description || !data.contactName || !data.contactEmail || data.attested !== true) {
          return json({ error: 'Complete the required job and contact details.' }, 400);
        }
        await env.DB.prepare(`
          INSERT INTO job_posts (
            created_at, company, title, category, location, work_mode,
            employment_type, salary_range, description, requirements,
            contact_name, contact_email, contact_phone, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')
        `).bind(
          new Date().toISOString(), data.company, data.title, data.category,
          data.location, data.workMode || '', data.employmentType || '',
          data.salaryRange || '', data.description, data.requirements || '',
          data.contactName, data.contactEmail, data.contactPhone || ''
        ).run();
        return json({ success: true, message: 'Opening published successfully.' });
      }

      if (url.pathname === '/api/jobs/interests' && request.method === 'POST') {
        const data = await request.json();
        if (!data.fullName || !data.phone || !data.email || !data.preferredRole || data.consent !== true) {
          return json({ error: 'Name, phone, email and preferred role are required.' }, 400);
        }
        await env.DB.prepare(`
          INSERT INTO job_interests (
            created_at, full_name, phone, email, preferred_role, job_category,
            preferred_location, work_mode, experience_level, skills, cv_link, consent_at, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New')
        `).bind(
          new Date().toISOString(), data.fullName, data.phone, data.email,
          data.preferredRole, data.jobCategory || '', data.preferredLocation || '',
          data.workMode || '', data.experienceLevel || '', data.skills || '', data.cvLink || '', new Date().toISOString()
        ).run();
        return json({ success: true, message: 'Career interest saved successfully.' });
      }

      /*
       * ============================================================
       * PUBLIC: TRAVEL ENQUIRY
       * ============================================================
       */

      if (
        url.pathname === '/api/travel' &&
        request.method === 'POST'
      ) {
        const data = await request.json();

        await env.DB.prepare(`
          INSERT INTO travel_applications (
            created_at, name, phone, email, origin, destination,
            travel_type, departure_date, details, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'New')
        `).bind(
          new Date().toISOString(),
          data.name || '',
          data.phone || '',
          data.email || '',
          data.origin || '',
          data.destination || '',
          data.travelType || '',
          data.departureDate || '',
          data.details || ''
        ).run();

        return json({ success: true, message: 'Travel enquiry received successfully' });
      }

      /*
       * ============================================================
       * ADMIN: LIST LOAN APPLICATIONS
       * ============================================================
       */

      if (
        url.pathname === '/api/admin/applications' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) {
          return json(
            { error: 'Unauthorized' },
            401
          );
        }

        const { results } = await env.DB
          .prepare(
            'SELECT * FROM loan_applications ORDER BY id DESC'
          )
          .all();

        return json(results);
      }

      /*
       * ============================================================
       * ADMIN: LIST PARTNERSHIP APPLICATIONS
       * ============================================================
       */

      if (
        url.pathname === '/api/admin/partnerships' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) {
          return json(
            { error: 'Unauthorized' },
            401
          );
        }

        const { results } = await env.DB
          .prepare(
            'SELECT * FROM partnership_applications ORDER BY id DESC'
          )
          .all();

        return json(results);
      }

      /*
       * ============================================================
       * ADMIN: LIST CAPITAL APPLICATIONS
       * ============================================================
       */

      if (
        url.pathname === '/api/admin/capital' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) {
          return json(
            { error: 'Unauthorized' },
            401
          );
        }

        const { results } = await env.DB
          .prepare(
            'SELECT * FROM capital_applications ORDER BY id DESC'
          )
          .all();

        return json(results);
      }

      if (
        url.pathname === '/api/admin/jobs' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) {
          return json({ error: 'Unauthorized' }, 401);
        }

        const { results } = await env.DB
          .prepare('SELECT * FROM job_applications ORDER BY id DESC')
          .all();

        return json(results);
      }

      if (
        url.pathname === '/api/admin/job-posts' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const { results } = await env.DB.prepare('SELECT * FROM job_posts ORDER BY id DESC').all();
        return json(results);
      }

      if (
        url.pathname === '/api/admin/job-posts' &&
        request.method === 'POST'
      ) {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const data = await request.json();
        if (!data.company || !data.title || !data.category || !data.location || !data.description || !data.contactName || !data.contactEmail) {
          return json({ error: 'Company, title, category, location, description, contact name and email are required.' }, 400);
        }

        await env.DB.prepare(`
          INSERT INTO job_posts (
            created_at, company, title, category, location, work_mode,
            employment_type, salary_range, description, requirements,
            contact_name, contact_email, contact_phone, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')
        `).bind(
          new Date().toISOString(), data.company, data.title, data.category,
          data.location, data.workMode || '', data.employmentType || '',
          data.salaryRange || '', data.description, data.requirements || '',
          data.contactName, data.contactEmail, data.contactPhone || ''
        ).run();

        return json({ success: true, message: 'Job posting added successfully.' });
      }

      if (
        url.pathname === '/api/admin/job-interests' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const { results } = await env.DB.prepare('SELECT * FROM job_interests ORDER BY id DESC').all();
        return json(results);
      }

      if (
        url.pathname === '/api/admin/travel' &&
        request.method === 'GET'
      ) {
        if (!(await isAuthorized(request))) {
          return json({ error: 'Unauthorized' }, 401);
        }

        const { results } = await env.DB
          .prepare('SELECT * FROM travel_applications ORDER BY id DESC')
          .all();

        return json(results);
      }

      /*
       * ============================================================
       * ADMIN: SET APPROVED LOAN AMOUNT
       * ============================================================
       */

      if (url.pathname === '/api/admin/loan-approved-amount' && request.method === 'POST') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const data = await request.json();
        const id = Number(data.id);
        if (!Number.isSafeInteger(id) || id < 1) return json({ error: 'A valid loan application id is required.' }, 400);

        const application = await env.DB.prepare(
          'SELECT amount, approved_amount_locked, status FROM loan_applications WHERE id = ?'
        ).bind(id).first();
        if (!application) return json({ error: 'Loan application not found.' }, 404);
        if (Number(application.approved_amount_locked) === 1 || String(application.status || '').trim().toLowerCase() === 'disbursed') {
          return json({
            error: 'The approved amount is locked because this loan has been disbursed.',
            approved_amount_locked: 1,
            status: application.status,
          }, 409);
        }

        let approvedAmount = null;
        if (data.approvedAmount !== null && data.approvedAmount !== undefined && data.approvedAmount !== '') {
          const parsedAmount = Number(data.approvedAmount);
          if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) {
            return json({ error: 'Approved amount must be a positive number.' }, 400);
          }
          if (Math.abs(parsedAmount - Number(application.amount || 0)) > 0.005) approvedAmount = parsedAmount;
        }

        const update = await env.DB.prepare(`
          UPDATE loan_applications SET approved_amount = ?
          WHERE id = ? AND approved_amount_locked = 0
            AND lower(trim(coalesce(status, ''))) != 'disbursed'
        `).bind(approvedAmount, id).run();
        if (!Number(update.meta.changes)) {
          const latest = await env.DB.prepare(
            'SELECT status, approved_amount_locked FROM loan_applications WHERE id = ?'
          ).bind(id).first();
          if (!latest) return json({ error: 'Loan application not found.' }, 404);
          return json({
            error: 'The approved amount is locked because this loan has been disbursed.',
            approved_amount_locked: Number(latest.approved_amount_locked) || 0,
            status: latest.status,
          }, 409);
        }
        return json({ success: true, approved_amount: approvedAmount });
      }

      /*
       * ============================================================
       * ADMIN: UPDATE APPLICATION STATUS
       * ============================================================
       */

      if (
        url.pathname === '/api/admin/update-status' &&
        request.method === 'POST'
      ) {
        if (!(await isAuthorized(request))) {
          return json(
            { error: 'Unauthorized' },
            401
          );
        }

        const {
          table,
          id,
          status
        } = await request.json();

        const validTables = [
          'loan_applications',
          'partnership_applications',
          'capital_applications',
          'job_applications',
            'job_posts',
          'job_interests',
          'travel_applications',
        ];

        if (!validTables.includes(table)) {
          return json(
            { error: 'Invalid table' },
            400
          );
        }

        const applicationType = {
          loan_applications: 'loan',
          capital_applications: 'capital',
          partnership_applications: 'partnership',
        }[table];
        const terminalStatus = ['rejected', 'disbursed'].includes(String(status || '').trim().toLowerCase());
        let linkedUserId = null;
        if (applicationType) {
          const ref = await env.DB.prepare(`
            SELECT user_id FROM customer_application_refs
            WHERE application_type = ? AND application_id = ?
          `).bind(applicationType, Number(id)).first();
          if (ref) {
            linkedUserId = Number(ref.user_id);
            const slot = await env.DB.prepare(`
              SELECT application_id FROM customer_application_slots
              WHERE user_id = ? AND application_type = ?
            `).bind(linkedUserId, applicationType).first();

            if (!terminalStatus && slot && slot.application_id !== null && Number(slot.application_id) !== Number(id)) {
              return json({ error: 'This customer already has another active application of this type.' }, 409);
            } else if (!terminalStatus && !slot) {
              if (!(await reserveApplicationSlot(linkedUserId, applicationType))) {
                return json({ error: 'This customer already has another active application of this type.' }, 409);
              }
              await env.DB.prepare(`
                UPDATE customer_application_slots SET application_id = ?
                WHERE user_id = ? AND application_type = ?
              `).bind(Number(id), linkedUserId, applicationType).run();
            } else if (!terminalStatus && slot.application_id === null) {
              return json({ error: 'An application of this type is currently being submitted. Try again shortly.' }, 409);
            }
          }
        }

        if (table === 'loan_applications') {
          await env.DB.prepare(`
            UPDATE loan_applications SET status = ?,
              approved_amount_locked = CASE
                WHEN lower(trim(?)) = 'disbursed' THEN 1
                ELSE approved_amount_locked
              END
            WHERE id = ?
          `).bind(status, status, id).run();
        } else {
          await env.DB.prepare(`UPDATE ${table} SET status = ? WHERE id = ?`)
            .bind(status, id).run();
        }

        if (applicationType && linkedUserId !== null && terminalStatus) {
          await env.DB.prepare(`
            DELETE FROM customer_application_slots
            WHERE user_id = ? AND application_type = ? AND application_id = ?
          `).bind(linkedUserId, applicationType, Number(id)).run();
        }

        /*
         * Send optional WhatsApp status update
         */

        const templateName =
          TEMPLATE_MAP[table] &&
          TEMPLATE_MAP[table][status];

        if (templateName) {
          const row = await env.DB
            .prepare(
              `SELECT * FROM ${table} WHERE id = ?`
            )
            .bind(id)
            .first();

          if (row && row.phone) {
            let params = [row.name];

            if (table === 'loan_applications') {
              params = [
                row.name,
                Number(row.amount || 0).toLocaleString()
              ];
            }

            if (table === 'capital_applications') {
              params = [
                row.name,
                row.business_name || 'your business',
                Number(
                  row.capital_requested || 0
                ).toLocaleString()
              ];
            }

            try {
              await sendWhatsAppTemplate(
                row.phone,
                templateName,
                params
              );
            } catch (e) {
              console.log(
                'WhatsApp send error:',
                e.message
              );
            }
          }
        }

        return json({
          success: true,
          message: 'Status updated successfully',
        });
      }

      if (url.pathname === '/api/admin/applications/edit' && request.method === 'POST') {
        if (!(await isAuthorized(request))) return json({ error: 'Unauthorized' }, 401);
        const data = await request.json();
        const table = data.table;
        const id = Number(data.id);
        const fields = data.fields && typeof data.fields === 'object' ? data.fields : {};
        if (!['capital_applications', 'partnership_applications'].includes(table)) {
          return json({ error: 'Only capital and partnership applications can be edited here.' }, 400);
        }
        if (!Number.isSafeInteger(id) || id < 1) return json({ error: 'A valid application id is required.' }, 400);
        const allowedFields = table === 'capital_applications'
          ? ['name','phone','email','business_name','business_stage','sector','location','business_description','problem_solved','target_customers','business_model','years_operating','monthly_revenue','monthly_expenses','capital_requested','equity_offered','capital_use','assets','team','competition','traction','website','registration_status','investment_reason','additional_info']
          : ['name','phone','email','dob','residence','occupation','shares','total_contribution','payout','payment_method','reason','next_of_kin'];
        const updates = allowedFields.filter((field) => Object.prototype.hasOwnProperty.call(fields, field));
        if (!updates.length) return json({ error: 'No editable application fields were provided.' }, 400);
        for (const field of updates) {
          const value = fields[field];
          if (value !== null && String(value).length > 5000) return json({ error: 'An application field is too long.' }, 400);
          if (['monthly_revenue','monthly_expenses','capital_requested','shares','total_contribution'].includes(field) && value !== '' && value !== null && !Number.isFinite(Number(value))) {
            return json({ error: 'Numeric application fields must contain valid numbers.' }, 400);
          }
        }
        const assignments = updates.map((field) => `${field} = ?`).join(', ');
        const values = updates.map((field) => {
          const value = fields[field];
          return ['monthly_revenue','monthly_expenses','capital_requested','shares','total_contribution'].includes(field) && value !== '' && value !== null ? Number(value) : value;
        });
        const result = await env.DB.prepare(`UPDATE ${table} SET ${assignments} WHERE id = ?`).bind(...values, id).run();
        if (!result.meta.changes) return json({ error: 'Application not found.' }, 404);
        const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(id).first();
        return json({ success: true, application: row });
      }

      /*
       * ============================================================
       * ADMIN: DELETE APPLICATIONS
       * ============================================================
       */

      if (
        url.pathname === '/api/admin/delete' &&
        request.method === 'POST'
      ) {
        if (!(await isAuthorized(request))) {
          return json(
            { error: 'Unauthorized' },
            401
          );
        }

        const {
          table,
          ids,
          all
        } = await request.json();

        const validTables = [
          'loan_applications',
          'partnership_applications',
          'capital_applications',
          'job_applications',
          'job_posts',
          'travel_applications',
        ];

        if (!validTables.includes(table)) {
          return json(
            { error: 'Invalid table' },
            400
          );
        }

        /*
         * Delete all
         */

        if (all) {
          await env.DB.prepare(
            `DELETE FROM ${table}`
          ).run();

          const applicationType = {
            loan_applications: 'loan',
            capital_applications: 'capital',
            partnership_applications: 'partnership',
          }[table];
          if (applicationType) {
            await env.DB.prepare(
              'DELETE FROM customer_application_refs WHERE application_type = ?'
            ).bind(applicationType).run();
            await env.DB.prepare(
              'DELETE FROM customer_application_slots WHERE application_type = ?'
            ).bind(applicationType).run();
          }

          return json({
            success: true,
            message: 'All applications deleted',
          });
        }

        /*
         * Delete selected IDs
         */

        if (!Array.isArray(ids) || ids.length === 0) {
          return json(
            { error: 'No ids provided' },
            400
          );
        }

        const placeholders = ids
          .map(() => '?')
          .join(',');

        await env.DB.prepare(
          `DELETE FROM ${table}
           WHERE id IN (${placeholders})`
        )
          .bind(...ids)
          .run();

        const applicationType = {
          loan_applications: 'loan',
          capital_applications: 'capital',
          partnership_applications: 'partnership',
        }[table];
        if (applicationType) {
          await env.DB.prepare(`
            DELETE FROM customer_application_refs
            WHERE application_type = ? AND application_id IN (${placeholders})
          `).bind(applicationType, ...ids).run();
          await env.DB.prepare(`
            DELETE FROM customer_application_slots
            WHERE application_type = ? AND application_id IN (${placeholders})
          `).bind(applicationType, ...ids).run();
        }

        return json({
          success: true,
          message: 'Selected applications deleted',
        });
      }

      /*
       * ============================================================
       * UNKNOWN ROUTE
       * ============================================================
       */

      return json(
        { error: 'Not found' },
        404
      );

    } catch (err) {
      console.error('Worker error:', err);

      return json(
        {
          error: err.message || 'Internal server error'
        },
        500
      );
    }
  },
};
