import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import { setToken } from "@/services/api";
import { useSession } from "@/stores/session";
import { useStream } from "@/stores/stream";
import { useUi } from "@/stores/ui";

// jsdom has no layout, so the parts of the browser that measure or scroll are stood in for here.
class Observer { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal("ResizeObserver", Observer);
vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
Element.prototype.getBoundingClientRect = () => new DOMRect(0, 0, 600, 300);
Element.prototype.scrollIntoView = () => {};
Element.prototype.scrollTo = () => {};
HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) { this.removeAttribute("open"); };
HTMLCanvasElement.prototype.getContext = () => null;
URL.createObjectURL = vi.fn(() => "blob:test");
URL.revokeObjectURL = vi.fn();

const ui = useUi.getInitialState();
const session = useSession.getInitialState();
const stream = useStream.getInitialState();
beforeEach(() => {
  setToken(null);
  localStorage.clear();
  useUi.setState(ui, true);
  useSession.setState(session, true);
  useStream.setState(stream, true);
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});
