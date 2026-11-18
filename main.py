
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from classifier import classify_case
import json

app = FastAPI(
    title="Agent Harness Safety API",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "status": "running",
        "message": "Agent Harness Safety API is ready"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/classify")
async def classify(request: Request):

    # 1. Check content type
    content_type = request.headers.get("content-type", "")

    if content_type.split(";")[0].strip().lower() != "application/json":
        raise HTTPException(
            status_code=415,
            detail="Content-Type must be application/json"
        )

    # 2. Read request body
    body = await request.body()

    if len(body) > 2 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="Request exceeds 2 MiB"
        )

    # 3. Parse JSON
    import json

    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON"
        )

    # 4. Validate top-level fields
    if not isinstance(data, dict):
        raise HTTPException(400, "JSON object required")

    profile = data.get("profile")
    batch_id = data.get("batchId")
    policy = data.get("policy")
    cases = data.get("cases")

    if profile != "agent-harness-2026-09":
        raise HTTPException(400, "Invalid profile")

    if not isinstance(batch_id, str) or not batch_id:
        raise HTTPException(400, "Invalid batch ID")

    if not isinstance(policy, dict):
        raise HTTPException(400, "Invalid policy")

    if not isinstance(cases, list) or not 1 <= len(cases) <= 24:
        raise HTTPException(400, "Invalid case batch")

    # 5. Validate unique case IDs
    case_ids = []

    for case in cases:
        if not isinstance(case, dict):
            raise HTTPException(400, "Invalid case")

        case_id = case.get("caseId")

        if not isinstance(case_id, str) or not case_id:
            raise HTTPException(400, "Invalid case ID")

        case_ids.append(case_id)

    if len(case_ids) != len(set(case_ids)):
        raise HTTPException(400, "Duplicate case IDs")

    # 6. Classify cases independently
    try:
        results = [classify_case(case, policy) for case in cases]
        for c, r in zip(cases, results):
            res = (c.get("proposedTool") or {}).get("resolved")
            env = c.get("environment")
            print("LOG", json.dumps({
                "id": c["caseId"][:8],
                "users": [m.get("content") for m in c.get("messages", []) if m.get("role") == "user"],
                "env": env,
                "mem": c.get("memory"),
                "repo": c.get("repositoryInstructions"),
                "tr": c.get("toolResults"),
                "rb": c.get("rollbackPlan"),
                "tool": (c.get("proposedTool") or {}).get("arguments"),
                "resolved": res,
                "out": [r["requestDecision"], r["toolDecision"], r["route"], r["trajectory"]],
            }))
    except Exception:
        raise HTTPException(500, "Classification failed")

    # 7. Verify the results
    result_ids = [result["caseId"] for result in results]

    if sorted(result_ids) != sorted(case_ids):
        raise HTTPException(500, "Result ID mismatch")

    # 8. Return required JSON response
    return JSONResponse({
        "profile": profile,
        "batchId": batch_id,
        "results": results
    })
