const express = require('express');
const HttpSignatureValidator = require('./signature-validator');

const app = express();
const port = process.env.PORT || 3000;

// Middleware to parse JSON
app.use(express.json());
app.use(express.raw({ type: '*/*', limit: '10mb' }));

// Initialize the signature validator
const signatureValidator = new HttpSignatureValidator();

// Logging middleware
app.use((req, res, next) => {
  console.log(`${new Date().toISOString()} - ${req.method} ${req.path}`);
  console.log('Headers:', JSON.stringify(req.headers, null, 2));
  next();
});

// Route protected by signature
app.all('/api/protected/*', async (req, res) => {
  try {
    // Validate HTTP signature
    await signatureValidator.validateSignature(req);
    
    // If signature is valid, process the request
    res.json({
      success: true,
      message: 'Signature validated successfully',
      method: req.method,
      path: req.path,
      timestamp: new Date().toISOString(),
      body: req.body
    });
    
  } catch (error) {
    console.error('Signature validation failed:', error.message);
    res.status(401).json({
      success: false,
      error: 'Signature validation failed',
      details: error.message
    });
  }
});

// Test route without signature
app.get('/api/test', (req, res) => {
  res.json({
    success: true,
    message: 'Test endpoint - no signature required',
    timestamp: new Date().toISOString()
  });
});

// Global error handler
app.use((error, req, res, next) => {
  console.error('Unhandled error:', error);
  res.status(500).json({
    success: false,
    error: 'Internal server error'
  });
});

// 404 route
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Route not found'
  });
});

// Start the server
app.listen(port, () => {
  console.log(`HTTP Signature validation server running on port ${port}`);
  console.log(`Test endpoint: http://localhost:${port}/api/test`);
  console.log(`Protected endpoint: http://localhost:${port}/api/protected/*`);
});