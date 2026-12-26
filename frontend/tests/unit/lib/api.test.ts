import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, del, download, get, hasToken, patch, post, put, query, refreshSession, request, setToken, whenSignedOut } from "@/services/api";
import { server } from "../helpers";

const signedOut = vi.fn();
whenSignedOut(signedOut);
const cookie = (value: string) => { document.cookie = `cs_csrf=${value}; path=/`; };
afterEach(() => {
  signedOut.mockClear();
  document.cookie = "cs_csrf=; path=/; max-age=0";
});

describe("requests", () => {
  it("sends the token, the method and a JSON body", async () => {
    setToken("t1");
    const calls = server({ "POST /x": { data: 1 }, "PATCH /x": { data: 2 }, "PUT /x": { data: 3 }, "DELETE /x": { data: 4 } });
    expect([await post("/x", { a: 1 }), await patch("/x", {}), await put("/x", {}), await del("/x")]).toEqual([1, 2, 3, 4]);
    expect(calls[0]).toMatchObject({ method: "POST", body: { a: 1 }, headers: { Authorization: "Bearer t1", "Content-Type": "application/json" } });
  });

  it("lets the browser set the type of a file upload", async () => {
    const calls = server({ "POST /file": { data: 1 } });
    await post("/file", new FormData());
    expect(calls[0].headers["Content-Type"]).toBeUndefined();
  });

  it("returns the page cursor of a list", async () => {
    server({ "GET /list": { data: [1], page: { cursor: "c", has_more: true } } });
    expect(await request("GET", "/list")).toEqual({ data: [1], page: { cursor: "c", has_more: true } });
  });

  it("turns a server error into words, field messages and a wait time", async () => {
    server({ "GET /x": { status: 429, error: { code: "RATE_LIMITED", message: "Slow down.", details: [{ field: "body.email", issue: "Taken" }] }, headers: { "Retry-After": "7" } } });
    const error = (await get("/x").catch((e) => e)) as ApiError;
    expect(error).toMatchObject({ status: 429, code: "RATE_LIMITED", message: "Slow down.", retryAfter: 7 });
    expect(error.field("email")).toBe("Taken");
    expect(error.field("mail")).toBeUndefined();
  });

  it("gives a reference for faults on the server's side only", async () => {
    const reply = (status: number) => () => Promise.resolve(new Response(JSON.stringify({ meta: { request_id: "req-7" }, error: { code: "X", message: "Oops." } }), { status }));
    vi.stubGlobal("fetch", reply(500));
    await expect(get("/x")).rejects.toThrow("Oops. Reference: req-7");
    vi.stubGlobal("fetch", reply(422));
    await expect(get("/x")).rejects.toThrow(/^Oops\.$/);
  });

  it("copes with an error that is not JSON, and with no network", async () => {
    server({ "GET /x": { status: 502, blob: "<html>" } });
    await expect(get("/x")).rejects.toMatchObject({ code: "UNKNOWN", status: 502 });
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
    await expect(get("/x")).rejects.toMatchObject({ code: "NETWORK", status: 0 });
    vi.stubGlobal("fetch", () => Promise.reject(new DOMException("stop", "AbortError")));
    await expect(get("/x")).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("session refresh", () => {
  it("refreshes once for many calls that fail together, then repeats them", async () => {
    cookie("a%2Bb");
    setToken("old");
    const calls = server({
      "GET /x": (c) => (c.headers.Authorization === "Bearer new" ? { data: "ok" } : { status: 401, error: { code: "TOKEN_EXPIRED", message: "" } }),
      "POST /auth/refresh": { data: { access_token: "new" } },
    });
    expect(await Promise.all([get("/x"), get("/x"), get("/x")])).toEqual(["ok", "ok", "ok"]);
    const refreshes = calls.filter((c) => c.path === "/auth/refresh");
    expect(refreshes).toHaveLength(1);
    expect(refreshes[0].headers["X-CSRF-Token"]).toBe("a+b");
    expect(signedOut).not.toHaveBeenCalled();
  });

  it("signs out when the refresh is refused", async () => {
    cookie("x");
    setToken("old");
    server({ "GET /x": { status: 401, error: { code: "TOKEN_EXPIRED", message: "Expired" } }, "POST /auth/refresh": { status: 401, error: {} } });
    await expect(get("/x")).rejects.toMatchObject({ status: 401 });
    expect(signedOut).toHaveBeenCalledOnce();
    expect(hasToken()).toBe(false);
  });

  it("keeps the session when the server is only down", async () => {
    cookie("x");
    setToken("old");
    server({ "GET /x": { status: 401, error: {} }, "POST /auth/refresh": { status: 503, error: { code: "DOWN", message: "Down" } } });
    await expect(get("/x")).rejects.toMatchObject({ status: 503 });
    expect(signedOut).not.toHaveBeenCalled();
  });

  it("does not ask the server when there is no session cookie, and does not retry a wrong password", async () => {
    setToken("t");
    const calls = server({ "POST /auth/login": { status: 401, error: { code: "BAD", message: "Wrong" } } });
    expect(await refreshSession()).toBe(false);
    await expect(post("/auth/login", {})).rejects.toMatchObject({ message: "Wrong" });
    expect(calls).toHaveLength(1);
  });
});

it("builds a query string without empty values", () => {
  expect(query({ a: 1, b: "", c: null, d: undefined, e: false, f: "x y" })).toBe("?a=1&e=false&f=x+y");
  expect(query({ a: "" })).toBe("");
});

it("downloads with the token and reports a refusal", async () => {
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  setToken("t");
  const calls = server({ "GET /r.pdf": { blob: "%PDF" }, "GET /no": { status: 403, error: { code: "NO", message: "Not allowed" } } });
  await download("/r.pdf", "r.pdf");
  expect(click).toHaveBeenCalledOnce();
  expect(calls[0].headers.Authorization).toBe("Bearer t");
  await expect(download("/no", "x")).rejects.toThrow("Not allowed");
  expect(click).toHaveBeenCalledOnce();
});
