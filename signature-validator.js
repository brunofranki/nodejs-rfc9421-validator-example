const crypto = require('crypto');
const { importJWK } = require('jose');
const fs = require('fs');

class HttpSignatureValidator {
  constructor() {
    this.jwkStore = new Map();
    this.loadJWKs();
  }

  // Load JWK keys from file
  loadJWKs() {
    try {
      const jwkData = JSON.parse(fs.readFileSync('./jwk.json', 'utf8'));
      jwkData.keys.forEach(jwk => {
        this.jwkStore.set(jwk.kid, jwk);
      });
      console.log(`Loaded ${this.jwkStore.size} JWK keys`);
    } catch (error) {
      console.error('Error loading JWK file:', error);
      throw error;
    }
  }

  // Parse the Signature header according to RFC 9421
  parseSignatureHeader(signatureHeader) {
    const signatures = {};
    
    // Split by commas, but be careful with quotes
    const parts = signatureHeader.split(/,(?=\s*[^"]*(?:"[^"]*"[^"]*)*$)/);
    
    for (const part of parts) {
      const trimmed = part.trim();
      const equalIndex = trimmed.indexOf('=');
      
      if (equalIndex === -1) continue;
      
      const key = trimmed.substring(0, equalIndex);
      let value = trimmed.substring(equalIndex + 1);
      
      // Remove quotes
      if (value.startsWith('"') && value.endsWith('"')) {
        value = value.slice(1, -1);
      }
      
      signatures[key] = value;
    }
    
    return signatures;
  }

  // Parse the Signature-Input header according to RFC 9421
  parseSignatureInputHeader(signatureInputHeader) {
    const inputs = {};
    
    const parts = signatureInputHeader.split(/,(?=\s*[^"]*(?:"[^"]*"[^"]*)*$)/);

    for (const part of parts) {
      const trimmed = part.trim();
      const equalIndex = trimmed.indexOf('=');
      
      if (equalIndex === -1) continue;
      
      const key = trimmed.substring(0, equalIndex);
      let value = trimmed.substring(equalIndex + 1);
      
      if (value.startsWith('(') && value.endsWith(')')) {
        value = value.slice(1, -1);
      }
      
      const params = this.parseParameters(value);
      inputs[key] = params;
    }
    
    return inputs;
  }

  // Parse parameters (components and metadata)
  parseParameters(paramString) {
    console.log("parseParameters", paramString);
    const components = [];
    const params = {};
    
    // First separate components (between parentheses) from parameters (after semicolon)
    const parensMatch = paramString.match(/^\(([^)]*)\)(.*)/);
    if (!parensMatch) {
      throw new Error(`Invalid parameter string format: ${paramString}`);
    }
    
    const componentsStr = parensMatch[1];
    const paramsStr = parensMatch[2];
    
    // Parse components
    if (componentsStr.trim()) {
      // Split by spaces but respect quotes
      const componentMatches = componentsStr.match(/"[^"]*"|[^\s]+/g) || [];
      for (const component of componentMatches) {
        components.push(component.replace(/^"|"$/g, ''));
      }
    }
    
    // Parse parameters (after semicolon)
    if (paramsStr.trim()) {
      const paramParts = paramsStr.split(';').filter(part => part.trim());
      for (const part of paramParts) {
        const equalIndex = part.indexOf('=');
        if (equalIndex !== -1) {
          const key = part.substring(0, equalIndex).trim();
          let value = part.substring(equalIndex + 1).trim();
          
          // Remove quotes if present
          if (value.startsWith('"') && value.endsWith('"')) {
            value = value.slice(1, -1);
          }
          
          params[key] = value;
        }
      }
    }

    console.log("components", components, "params", params);
    
    return { components, params };
  }

  // Build signature base according to RFC 9421
  buildSignatureBase(req, components, params) {
    const lines = [];
    
    for (const component of components) {
      if (component.startsWith('@')) {
        // Pseudo-header
        const pseudoHeader = component.substring(1);
        let value;
        
        switch (pseudoHeader) {
          case 'method':
            value = req.method.toUpperCase();
            break;
          case 'target-uri':
            value = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
            break;
          case 'authority':
            value = req.get('host');
            break;
          case 'scheme':
            value = req.protocol;
            break;
          case 'request-target':
            value = req.originalUrl;
            break;
          case 'path':
            value = req.path;
            break;
          case 'query':
            value = req.query ? new URLSearchParams(req.query).toString() : '';
            break;
          default:
            throw new Error(`Unknown pseudo-header: @${pseudoHeader}`);
        }
        
        lines.push(`"${component}": ${value}`);
      } else {
        // Standard HTTP header
        const headerValue = req.get(component);
        if (headerValue === undefined) {
          throw new Error(`Missing header: ${component}`);
        }
        lines.push(`"${component}": ${headerValue}`);
      }
    }
    
    // Add signature parameters
    const signatureParams = [];
    for (const [key, value] of Object.entries(params)) {
      if (key === 'created' || key === 'expires') {
        // 'created' and 'expires' parameters are numeric timestamps
        signatureParams.push(`${key}=${value}`);
      } else {
        // Other parameters are strings
        signatureParams.push(`${key}=${JSON.stringify(value)}`);
      }
    }
    
    if (signatureParams.length > 0) {
      lines.push(`"@signature-params": (${components.map(c => `"${c}"`).join(' ')});${signatureParams.join(';')}`);
    } else {
      lines.push(`"@signature-params": (${components.map(c => `"${c}"`).join(' ')})`);
    }
    
    return lines.join('\n');
  }

  // Validate signature
  async validateSignature(req) {
    try {
      const signatureHeader = req.get('Signature');
      const signatureInputHeader = req.get('Signature-Input');
      
      if (!signatureHeader || !signatureInputHeader) {
        throw new Error('Missing Signature or Signature-Input headers');
      }
      
      const signatures = this.parseSignatureHeader(signatureHeader);
      const signatureInputs = this.parseSignatureInputHeader(signatureInputHeader);
      
      // Validate each signature
      for (const [sigName, signatureValue] of Object.entries(signatures)) {
        const input = signatureInputs[sigName];
        if (!input) {
          throw new Error(`No input found for signature: ${sigName}`);
        }
        
        const { components, params } = input;
        const keyId = params.keyid;
        
        if (!keyId) {
          throw new Error(`No keyid specified for signature: ${sigName}`);
        }
        
        const jwk = this.jwkStore.get(keyId);
        if (!jwk) {
          throw new Error(`Unknown key ID: ${keyId}`);
        }
        
        // Build signature base
        const signatureBase = this.buildSignatureBase(req, components, params);
        console.log('Signature Base:', signatureBase);
        
        // Import JWK key
        const publicKey = await importJWK(jwk);

        console.log("publicKey", publicKey);
        
        // Verify signature
        const signatureBytes = Buffer.from(signatureValue, 'base64');
        const isValid = crypto.verify(
          this.getAlgorithmFromJWK(jwk),
          Buffer.from(signatureBase, 'utf8'),
          publicKey,
          signatureBytes
        );
        
        if (!isValid) {
          throw new Error(`Invalid signature: ${sigName}`);
        }
      }
      
      return true;
    } catch (error) {
      console.error('Signature validation error:', error);
      throw error;
    }
  }

  // Get signature algorithm from JWK
  getAlgorithmFromJWK(jwk) {
    switch (jwk.alg) {
      case 'RS256': return 'RSA-SHA256';
      case 'RS384': return 'RSA-SHA384';
      case 'RS512': return 'RSA-SHA512';
      case 'ES256': return 'sha256';
      case 'ES384': return 'sha384';
      case 'ES512': return 'sha512';
      default:
        throw new Error(`Unsupported algorithm: ${jwk.alg}`);
    }
  }
}

module.exports = HttpSignatureValidator;
