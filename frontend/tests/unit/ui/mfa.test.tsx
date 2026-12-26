import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { MfaSetup } from "@/features/auth/MfaSetup";
import { ME, server, show } from "../helpers";

vi.mock("qrcode", () => ({ default: { toCanvas: () => Promise.resolve() } }));

it("the last step of two-step setup says when the server can't be reached, and works on the next try", async () => {
  let online = false;
  server({
    "POST /auth/mfa/enroll": { data: { secret: "ABC", otpauth_uri: "otpauth://totp/x", backup_codes: ["1111-2222"] } },
    "POST /auth/mfa/verify": { data: { access_token: "t" } },
    "GET /auth/me": () => { if (!online) throw new TypeError("network"); return { data: ME }; },
  });
  const done = vi.fn();
  show(<MfaSetup onDone={done} />);
  await userEvent.click(screen.getByRole("button"));
  await userEvent.type(await screen.findByLabelText("6-digit code"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await userEvent.click(await screen.findByLabelText("I have saved my backup codes"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("can't be reached");
  expect(done).not.toHaveBeenCalled();
  online = true;
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await vi.waitFor(() => expect(done).toHaveBeenCalledOnce());
});
