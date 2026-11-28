'use strict';
require('dotenv').config();
const { createApp } = require('./app');

const port = Number(process.env.PORT) || 3000;
// Loopback only by default: other devices on the network cannot connect.
// Set HOST=0.0.0.0 only behind a reverse proxy in a real deployment.
const host = process.env.HOST || '127.0.0.1';
createApp().listen(port, host, () => {
  console.log(`BLVCK OAK site running on http://${host}:${port}`);
});
