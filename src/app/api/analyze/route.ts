import { NextResponse } from "next/server";
import { runHybridAnalysis } from "@/lib/gemini";

export const runtime = "nodejs";
export const maxDuration = 35;

export async function POST(request: Request) {
  let body: unknown;

  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      {
        ok: false,
        code: "VALIDATION_ERROR",
        error: "Request body must be valid JSON.",
      },
      { status: 400 }
    );
  }

  const result = await runHybridAnalysis(body);

  return NextResponse.json(result.body, {
    status: result.status,
    headers: {
      "Cache-Control": "no-store",
    },
  });
}
