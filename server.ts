import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  FIELD_LIMITS,
  PROBLEM_CATEGORIES,
  SEVERITY_LEVELS,
  type ConfidenceLevel,
  type ProblemCategory,
  type SeverityLevel,
  type StructuredAnalysisResponse,
  type TrustedPortalLink,
} from './src/types/civic.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Server-side Gemini client with required telemetry header
function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

// Trusted, pre-configured public civic reference portals (never AI-invented)
const TRUSTED_PORTALS_BY_CATEGORY: Record<ProblemCategory, TrustedPortalLink[]> = {
  'Road Potholes & Damaged Roads': [
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Centralized public grievance portal for municipal & state road complaints',
    },
    {
      label: 'NHAI Highway Helpline (National Highways Only)',
      url: 'https://nhai.gov.in/',
      scope: 'National highway pothole & road hazard reporting',
      helpline: '1033',
    },
  ],
  'Open Manholes': [
    {
      label: 'National Emergency Response System (Immediate Hazard)',
      url: 'https://112.gov.in/',
      scope: 'Immediate life-safety hazard on active roads or footpaths',
      helpline: '112',
    },
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Municipal drainage and civic infrastructure escalation',
    },
  ],
  'Waterlogging & Local Flooding': [
    {
      label: 'National Emergency Response System (Severe Flooding)',
      url: 'https://112.gov.in/',
      scope: 'Emergency rescue or severe waterlogging hazard',
      helpline: '112',
    },
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Urban drainage & stormwater clearance grievances',
    },
  ],
  'Garbage Accumulation': [
    {
      label: 'Swachhata MoHUA Citizen Portal',
      url: 'https://swachhata.mohua.gov.in/',
      scope: 'Ministry of Housing & Urban Affairs sanitation and waste reporting',
    },
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Municipal solid waste management escalation',
    },
  ],
  'Broken Streetlights': [
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Municipal street lighting & public safety infrastructure',
    },
  ],
  'Damaged Public Infrastructure': [
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'Public works, footpaths, railings, and municipal assets',
    },
  ],
  'Other Public Safety & Cleanliness': [
    {
      label: 'National Emergency Response System (If Urgent Hazard)',
      url: 'https://112.gov.in/',
      scope: 'Immediate safety threats requiring police, fire, or medical response',
      helpline: '112',
    },
    {
      label: 'CPGRAMS Public Grievance Portal (Govt. of India)',
      url: 'https://pgportal.gov.in/',
      scope: 'General public grievance submission',
    },
  ],
};

const ALLOWED_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const ALLOWED_AUDIO_MIMES = new Set([
  'audio/webm',
  'audio/mp3',
  'audio/mpeg',
  'audio/wav',
  'audio/ogg',
  'audio/mp4',
  'audio/x-m4a',
]);

function generateReportId(): string {
  const year = new Date().getFullYear();
  const token = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `NS-${year}-${token}`;
}

function clampString(value: unknown, maxLen: number, fallback = ''): string {
  if (typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  return trimmed.length > maxLen ? trimmed.slice(0, maxLen) : trimmed;
}

function clampStringArray(value: unknown, maxItems: number, maxLen: number): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => clampString(item, maxLen));
}

function normalizeCategory(raw: unknown): ProblemCategory {
  if (typeof raw === 'string') {
    const exact = PROBLEM_CATEGORIES.find((c) => c.toLowerCase() === raw.trim().toLowerCase());
    if (exact) return exact;
  }
  return 'Other Public Safety & Cleanliness';
}

function normalizeSeverity(raw: unknown): SeverityLevel {
  if (typeof raw === 'string') {
    const exact = SEVERITY_LEVELS.find((s) => s.toLowerCase() === raw.trim().toLowerCase());
    if (exact) return exact;
  }
  return 'Medium';
}

function normalizeConfidence(raw: unknown): ConfidenceLevel {
  if (raw === 'High' || raw === 'Medium' || raw === 'Low') return raw;
  return 'Medium';
}

function formatUserProvidedLocation(locationInput: {
  city?: string;
  area?: string;
  landmark?: string;
  hasCoordinates?: boolean;
  latitude?: number;
  longitude?: number;
}): { formatted: string; parts: string[] } {
  const parts: string[] = [];
  const landmark = clampString(locationInput.landmark, FIELD_LIMITS.landmarkMax);
  const area = clampString(locationInput.area, FIELD_LIMITS.areaMax);
  const city = clampString(locationInput.city, FIELD_LIMITS.cityMax);
  if (landmark) parts.push(landmark);
  if (area) parts.push(area);
  if (city) parts.push(city);
  if (
    locationInput.hasCoordinates &&
    typeof locationInput.latitude === 'number' &&
    typeof locationInput.longitude === 'number' &&
    Number.isFinite(locationInput.latitude) &&
    Number.isFinite(locationInput.longitude)
  ) {
    parts.push(`GPS (${locationInput.latitude.toFixed(5)}, ${locationInput.longitude.toFixed(5)})`);
  }
  return {
    formatted: parts.length > 0 ? parts.join(', ') : 'Not specified — citizen confirmation required',
    parts,
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '14mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.status(200).json({
      status: 'ok',
      service: 'NagarSetu AI',
      environment: isProd ? 'production' : 'development',
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
      timestamp: new Date().toISOString(),
    });
  });

  // Voice recording transcription via Gemini
  app.post('/api/transcribe', async (req: Request, res: Response) => {
    try {
      const { audioBase64, mimeType, languageHint } = req.body ?? {};
      if (typeof audioBase64 !== 'string' || audioBase64.length === 0) {
        res.status(400).json({ error: 'Audio payload is required for transcription.' });
        return;
      }
      if (audioBase64.length > 12_000_000) {
        res.status(413).json({ error: 'Audio recording exceeds the 9 MB size limit.' });
        return;
      }
      const normalizedMime = typeof mimeType === 'string' ? mimeType.split(';')[0].trim().toLowerCase() : 'audio/webm';
      if (!ALLOWED_AUDIO_MIMES.has(normalizedMime)) {
        res.status(400).json({ error: `Unsupported audio format: ${normalizedMime}` });
        return;
      }

      const ai = getGeminiClient();
      const hintText =
        languageHint === 'hi'
          ? 'Transcribe accurately in Hindi (Devanagari script) or Hinglish as spoken. Preserve all location names and details faithfully without inventing anything.'
          : languageHint === 'en'
            ? 'Transcribe accurately in English. Preserve all location names and details faithfully without inventing anything.'
            : 'Transcribe accurately in the spoken language (Hindi, English, or mixed Hinglish). Preserve all location names and details faithfully without inventing anything.';

      const response = await ai.models.generateContent({
        model: 'gemini-3.5-transcribe',
        contents: {
          parts: [
            {
              inlineData: {
                mimeType: normalizedMime,
                data: audioBase64,
              },
            },
            {
              text: `${hintText} Return only the verbatim transcription text.`,
            },
          ],
        },
      });

      const transcript = (response.text ?? '').trim();
      if (!transcript) {
        res.status(422).json({ error: 'Could not transcribe clear speech from the audio recording. Please try speaking closer to the microphone or type your report.' });
        return;
      }

      res.json({ transcript });
    } catch (error) {
      console.error('Transcription error:', error);
      const message = error instanceof Error ? error.message : 'Failed to transcribe audio.';
      res.status(500).json({ error: message });
    }
  });

  // Multimodal civic problem analyzer via Gemini
  app.post('/api/analyze', async (req: Request, res: Response) => {
    try {
      const body = req.body ?? {};
      const description = clampString(body.description, FIELD_LIMITS.descriptionMax);
      const languagePref = body.language === 'hi' || body.language === 'en' ? body.language : 'auto';
      const rawLocation = body.locationInput ?? {};
      const imageBase64 = typeof body.imageBase64 === 'string' ? body.imageBase64 : '';
      const imageMimeType = typeof body.imageMimeType === 'string' ? body.imageMimeType.trim().toLowerCase() : '';

      if (!description && !imageBase64) {
        res.status(400).json({
          error: 'Please provide a problem description (text or voice) or upload a photograph to analyze.',
        });
        return;
      }

      if (imageBase64) {
        if (imageBase64.length > 10_500_000) {
          res.status(413).json({ error: 'Uploaded image exceeds maximum allowed size.' });
          return;
        }
        if (!ALLOWED_IMAGE_MIMES.has(imageMimeType)) {
          res.status(400).json({ error: 'Please upload a valid JPEG, PNG, or WebP photograph.' });
          return;
        }
      }

      const locSummary = formatUserProvidedLocation({
        city: rawLocation.city,
        area: rawLocation.area,
        landmark: rawLocation.landmark,
        hasCoordinates: Boolean(rawLocation.hasCoordinates),
        latitude: typeof rawLocation.latitude === 'number' ? rawLocation.latitude : undefined,
        longitude: typeof rawLocation.longitude === 'number' ? rawLocation.longitude : undefined,
      });

      const ai = getGeminiClient();
      const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];

      if (imageBase64 && imageMimeType) {
        parts.push({
          inlineData: {
            mimeType: imageMimeType,
            data: imageBase64,
          },
        });
      }

      const promptText = [
        'Analyze this citizen civic problem submission for NagarSetu AI.',
        `Language preference hint: ${languagePref}. Note: citizen text may be in Hindi, English, or Hinglish; output structured fields in clear English (while preserving key local landmark names accurately).`,
        `Citizen text/voice description: ${description ? description : '[No text provided — analyze solely from the attached photograph]'}`,
        `User-provided location fields: ${locSummary.formatted}`,
        imageBase64 ? 'A photograph has been attached. Inspect it carefully for real civic hazards, road/drainage/lighting/waste conditions, and visible context.' : 'No photograph was attached.',
      ].join('\n\n');

      parts.push({ text: promptText });

      const systemInstruction = `You are the NagarSetu AI Civic Intelligence Engine. Your job is to transform messy citizen descriptions (in Hindi, English, or Hinglish) and optional field photographs into a structured, verifiable civic report.

STRICT RELIABILITY & HONESTY RULES:
1. NEVER invent, guess, or fabricate locations, street names, ward numbers, municipal departments, official phone numbers, or authority contact emails.
2. If the user did not provide a city, street, pole number, or landmark (and none is unmistakably legible on a street sign in the photo), put "Not specified — citizen confirmation required" in location and list the missing spatial details in missing_information.
3. Choose problem_category strictly from:
   - "Road Potholes & Damaged Roads"
   - "Open Manholes"
   - "Waterlogging & Local Flooding"
   - "Garbage Accumulation"
   - "Broken Streetlights"
   - "Damaged Public Infrastructure"
   - "Other Public Safety & Cleanliness"
4. Assess severity strictly as "Low", "Medium", "High", or "Critical", and explain the exact reasoning in severity_reasoning.
   - Open manholes on roads/walkways, deep flooded roads with hidden hazards, or exposed electrical/structural collapse risks are typically High or Critical and should set is_emergency_hazard = true with concise emergency_guidance reminding citizens to stay safe and contact local emergency services (e.g., 112) if someone is in immediate danger.
5. Clearly separate provenance arrays:
   - user_provided_facts: ONLY facts explicitly typed, spoken, or entered in location fields by the citizen.
   - ai_inferred_facts: ONLY analytical interpretations or visual observations inferred by Gemini from the photo or description.
   - needs_human_confirmation: Specific details a human citizen or civic reviewer must verify before action (e.g., exact pole ID, depth, whether traffic is blocked, exact address).
6. recommended_actions: Practical, grounded citizen safety & reporting steps tailored to the detected issue (e.g., maintaining safe distance from open manholes, avoiding flooded stretches, noting pole/landmark identifiers). Prefix AI-suggested precautions clearly without claiming official dispatch.
7. Never claim the complaint has been dispatched to or verified by a government authority.`;

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: { parts },
        config: {
          systemInstruction,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              problem_category: {
                type: Type.STRING,
                enum: [...PROBLEM_CATEGORIES],
              },
              problem_title: { type: Type.STRING },
              description: { type: Type.STRING },
              location: { type: Type.STRING },
              severity: {
                type: Type.STRING,
                enum: [...SEVERITY_LEVELS],
              },
              severity_reasoning: { type: Type.STRING },
              people_affected: { type: Type.STRING },
              safety_concerns: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              missing_information: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              recommended_actions: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              confidence: {
                type: Type.STRING,
                enum: ['High', 'Medium', 'Low'],
              },
              user_provided_facts: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              ai_inferred_facts: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              needs_human_confirmation: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              detected_language: { type: Type.STRING },
              is_emergency_hazard: { type: Type.BOOLEAN },
              emergency_guidance: { type: Type.STRING },
              image_observations: { type: Type.STRING },
            },
            required: [
              'problem_category',
              'problem_title',
              'description',
              'location',
              'severity',
              'severity_reasoning',
              'people_affected',
              'safety_concerns',
              'missing_information',
              'recommended_actions',
              'confidence',
              'user_provided_facts',
              'ai_inferred_facts',
              'needs_human_confirmation',
              'detected_language',
              'is_emergency_hazard',
              'emergency_guidance',
              'image_observations',
            ],
          },
        },
      });

      const rawText = (response.text ?? '').trim();
      if (!rawText) {
        res.status(502).json({ error: 'Gemini returned an empty analysis response. Please try again.' });
        return;
      }

      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      const category = normalizeCategory(parsed.problem_category);
      const portals = TRUSTED_PORTALS_BY_CATEGORY[category] ?? [];

      // Enforce verified-only trusted facts solely from configured server registry
      const trustedVerifiedFacts: string[] = portals.map(
        (portal) =>
          `Configured Public Reference: ${portal.label} (${portal.url})${portal.helpline ? ` — Helpline ${portal.helpline}` : ''}`
      );

      // Ensure user-provided location is preserved faithfully if present
      const finalLocation =
        locSummary.parts.length > 0
          ? locSummary.formatted
          : clampString(parsed.location, FIELD_LIMITS.locationMax, 'Not specified — citizen confirmation required');

      const result: StructuredAnalysisResponse = {
        report_id: generateReportId(),
        problem_category: category,
        problem_title: clampString(parsed.problem_title, FIELD_LIMITS.titleMax, 'Civic Infrastructure Issue'),
        description: clampString(
          parsed.description,
          FIELD_LIMITS.descriptionMax,
          description || 'Visual civic issue reported via photograph.'
        ),
        location: finalLocation,
        severity: normalizeSeverity(parsed.severity),
        severity_reasoning: clampString(
          parsed.severity_reasoning,
          FIELD_LIMITS.severityReasoningMax,
          'Assessed from provided description and visual context.'
        ),
        people_affected: clampString(
          parsed.people_affected,
          FIELD_LIMITS.peopleAffectedMax,
          'Local commuters and nearby residents (exact count requires confirmation)'
        ),
        safety_concerns: clampStringArray(parsed.safety_concerns, FIELD_LIMITS.listMaxItems, 280),
        missing_information: clampStringArray(parsed.missing_information, FIELD_LIMITS.listMaxItems, 280),
        recommended_actions: clampStringArray(parsed.recommended_actions, FIELD_LIMITS.listMaxItems, 360),
        verification_status: 'AI-Analyzed — Unverified (Requires Citizen Confirmation)',
        confidence: normalizeConfidence(parsed.confidence),
        user_provided_facts: clampStringArray(parsed.user_provided_facts, FIELD_LIMITS.factListMaxItems, 280),
        ai_inferred_facts: clampStringArray(parsed.ai_inferred_facts, FIELD_LIMITS.factListMaxItems, 280),
        trusted_verified_facts: trustedVerifiedFacts.slice(0, FIELD_LIMITS.trustedListMaxItems),
        needs_human_confirmation: clampStringArray(
          parsed.needs_human_confirmation,
          FIELD_LIMITS.factListMaxItems,
          280
        ),
        detected_language: clampString(parsed.detected_language, 40, 'English'),
        is_emergency_hazard: Boolean(parsed.is_emergency_hazard),
        emergency_guidance: Boolean(parsed.is_emergency_hazard)
          ? clampString(
              parsed.emergency_guidance,
              580,
              'Immediate hazard detected: keep a safe distance and alert nearby pedestrians if safe. NagarSetu AI does not replace emergency services — dial 112 for immediate danger.'
            )
          : '',
        image_observations: imageBase64
          ? clampString(parsed.image_observations, 980, 'Photograph analyzed alongside citizen input.')
          : '',
        trusted_portals: portals,
      };

      res.json(result);
    } catch (error) {
      console.error('Analysis error:', error);
      const message = error instanceof Error ? error.message : 'Failed to analyze civic report.';
      res.status(500).json({ error: message });
    }
  });

  // Ensure unknown /api/* requests always return JSON 404 rather than SPA HTML
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath, { index: 'index.html', maxAge: '1h' }));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(500).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    if (!process.env.GEMINI_API_KEY) {
      console.warn('Warning: GEMINI_API_KEY is not set. /api/analyze and /api/transcribe will return configuration errors.');
    }
    console.log(`NagarSetu AI server running on http://0.0.0.0:${PORT} (${isProd ? 'production' : 'development'})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
