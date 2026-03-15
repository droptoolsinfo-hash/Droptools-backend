const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const jwt = require('jsonwebtoken');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

// In-memory store (substitui por uma base de dados se quiseres persistência)
const activeSubscribers = new Map(); // email -> { customerId, subscriptionId, active }
const sessions = new Map(); // token -> { email, expires }

app.use(cors({ origin: process.env.FRONTEND_URL || '*' }));

// Stripe webhook precisa do body raw
app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.log('Webhook error:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  switch (event.type) {
    case 'customer.subscription.created':
    case 'customer.subscription.updated': {
      const sub = event.data.object;
      if (sub.status === 'active') {
        const customer = await stripe.customers.retrieve(sub.customer);
        const email = customer.email.toLowerCase();
        activeSubscribers.set(email, {
          customerId: sub.customer,
          subscriptionId: sub.id,
          active: true
        });
        console.log(`✅ Acesso activado: ${email}`);
      }
      break;
    }
    case 'customer.subscription.deleted': {
      const sub = event.data.object;
      const customer = await stripe.customers.retrieve(sub.customer);
      const email = customer.email.toLowerCase();
      activeSubscribers.delete(email);
      // Invalida todas as sessões deste email
      for (const [token, data] of sessions.entries()) {
        if (data.email === email) sessions.delete(token);
      }
      console.log(`❌ Acesso revogado: ${email}`);
      break;
    }
    case 'invoice.payment_failed': {
      const invoice = event.data.object;
      const customer = await stripe.customers.retrieve(invoice.customer);
      const email = customer.email.toLowerCase();
      activeSubscribers.delete(email);
      for (const [token, data] of sessions.entries()) {
        if (data.email === email) sessions.delete(token);
      }
      console.log(`⚠️ Pagamento falhado, acesso suspenso: ${email}`);
      break;
    }
  }

  res.json({ received: true });
});

app.use(express.json());

// Login — cliente envia email, verificamos se tem subscrição activa
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email) {
    return res.status(400).json({ error: 'Email obrigatório' });
  }

  const emailLower = email.toLowerCase().trim();
  const subscriber = activeSubscribers.get(emailLower);

  if (!subscriber || !subscriber.active) {
    return res.status(403).json({ error: 'Sem subscrição activa. Acede a droptools.com para subscrever.' });
  }

  // Verifica password se definida (opcional — podes usar só email)
  if (process.env.MEMBER_PASSWORD && password !== process.env.MEMBER_PASSWORD) {
    return res.status(401).json({ error: 'Password incorrecta' });
  }

  // Gera token JWT com expiração de 24h
  const token = jwt.sign(
    { email: emailLower, sub: subscriber.subscriptionId },
    JWT_SECRET,
    { expiresIn: '24h' }
  );

  // Guarda sessão
  sessions.set(token, {
    email: emailLower,
    expires: Date.now() + 24 * 60 * 60 * 1000,
    ip: req.ip
  });

  // Limpa sessões expiradas
  for (const [t, data] of sessions.entries()) {
    if (data.expires < Date.now()) sessions.delete(t);
  }

  res.json({ token, email: emailLower });
});

// Verifica token — o frontend chama isto para validar sessão
app.post('/auth/verify', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');

  if (!token) return res.status(401).json({ valid: false });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const session = sessions.get(token);

    if (!session) return res.status(401).json({ valid: false, error: 'Sessão inválida' });
    if (session.expires < Date.now()) {
      sessions.delete(token);
      return res.status(401).json({ valid: false, error: 'Sessão expirada' });
    }

    // Verifica se ainda tem subscrição activa
    const subscriber = activeSubscribers.get(decoded.email);
    if (!subscriber || !subscriber.active) {
      sessions.delete(token);
      return res.status(403).json({ valid: false, error: 'Subscrição cancelada' });
    }

    res.json({ valid: true, email: decoded.email });
  } catch {
    res.status(401).json({ valid: false });
  }
});

// Logout
app.post('/auth/logout', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (token) sessions.delete(token);
  res.json({ success: true });
});

// Admin — adicionar subscriber manualmente (para os teus 200 actuais)
app.post('/admin/add', (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  if (adminKey !== process.env.ADMIN_KEY) {
    return res.status(403).json({ error: 'Não autorizado' });
  }

  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email obrigatório' });

  activeSubscribers.set(email.toLowerCase().trim(), {
    customerId: 'manual',
    subscriptionId: 'manual',
    active: true
  });

  res.json({ success: true, email });
});

// Admin — remover subscriber manualmente
app.post('/admin/remove', (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  if (adminKey !== process.env.ADMIN_KEY) {
    return res.status(403).json({ error: 'Não autorizado' });
  }

  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email obrigatório' });

  activeSubscribers.delete(email.toLowerCase().trim());
  res.json({ success: true, email });
});

// Admin — listar todos os subscribers activos
app.get('/admin/subscribers', (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  if (adminKey !== process.env.ADMIN_KEY) {
    return res.status(403).json({ error: 'Não autorizado' });
  }

  res.json({
    total: activeSubscribers.size,
    subscribers: Array.from(activeSubscribers.keys())
  });
});

app.get('/health', (req, res) => res.json({ status: 'ok', subscribers: activeSubscribers.size }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Droptools backend a correr na porta ${PORT}`));
