/**
 * OSINT Commander — Dashboard Server & Realtime Socket.IO Bridge
 * Copyright (c) 2026 Joerg 'PD8JO' Stephan
 * SPDX-License-Identifier: Apache-2.0
 */

const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const { createClient } = require('redis');

const PORT = parseInt(process.env.PORT || '3000', 10);
const ENGINE_URL = (process.env.ENGINE_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379/0';
const ORG_NAME = process.env.ORG_NAME || 'OSINT Commander';

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(express.json({ limit: '5mb' }));
app.use(express.text({ type: ['text/*', 'application/x-www-form-urlencoded'], limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Runtime UI branding endpoint
app.get('/ui-config.json', (_req, res) => {
  res.json({
    org_name: ORG_NAME,
    version: '1.0.0',
  });
});

// Transparent reverse proxy for /api/* -> FastAPI OSINT Engine (forwards auth & webhook headers)
app.all('/api/*', async (req, res) => {
  const targetUrl = `${ENGINE_URL}${req.originalUrl}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 90000);

  try {
    const headers = { Accept: 'application/json' };
    if (req.headers['authorization']) headers['Authorization'] = req.headers['authorization'];
    if (req.headers['x-api-key']) headers['X-API-Key'] = req.headers['x-api-key'];
    if (req.headers['x-osint-signature']) headers['X-OSINT-Signature'] = req.headers['x-osint-signature'];

    const fetchOpts = {
      method: req.method,
      headers,
      signal: controller.signal,
    };

    if (!['GET', 'HEAD'].includes(req.method) && req.body !== undefined) {
      if (typeof req.body === 'string') {
        headers['Content-Type'] = req.headers['content-type'] || 'text/plain; charset=utf-8';
        fetchOpts.body = req.body;
      } else {
        headers['Content-Type'] = 'application/json';
        fetchOpts.body = JSON.stringify(req.body);
      }
    }

    const upstream = await fetch(targetUrl, fetchOpts);
    const text = await upstream.text();
    res.status(upstream.status);
    res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json');
    res.send(text);
  } catch (err) {
    console.error(`[Dashboard Proxy] ${req.method} ${targetUrl} failed:`, err.message);
    res.status(502).json({
      detail: `OSINT Engine unreachable at ${ENGINE_URL}: ${err.message}`,
    });
  } finally {
    clearTimeout(timeout);
  }
});

// SPA fallback
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Socket.IO connection tracking
io.on('connection', (socket) => {
  socket.emit('cockpit:connected', { status: 'online', org_name: ORG_NAME });
});

// Redis Pub/Sub subscriber -> broadcasts live OSINT pipeline steps to browsers
async function startRedisBridge() {
  const subscriber = createClient({
    url: REDIS_URL,
    socket: {
      reconnectStrategy: (retries) => Math.min(retries * 500, 5000),
    },
  });

  subscriber.on('error', (err) => {
    console.warn('[Dashboard Redis] PubSub notice:', err.message);
  });

  try {
    await subscriber.connect();
    console.log(`[Dashboard] Connected to Redis Pub/Sub at ${REDIS_URL}`);
    await subscriber.subscribe('osint:events', (message) => {
      try {
        const parsed = JSON.parse(message);
        io.emit('osint:event', parsed);
      } catch (_) {}
    });
  } catch (err) {
    console.warn('[Dashboard] Redis PubSub not connected yet; will retry:', err.message);
  }
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[Dashboard] OSINT Commander Cockpit listening on http://0.0.0.0:${PORT}`);
  console.log(`[Dashboard] Proxying API traffic to ${ENGINE_URL}`);
  startRedisBridge();
});

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  });
}
