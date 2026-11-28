'use strict';
require('dotenv').config();
const { createApp } = require('./app');

const port = Number(process.env.PORT) || 3000;
createApp().listen(port, () => {
  console.log(`BLVCK OAK site running on http://localhost:${port}`);
});
