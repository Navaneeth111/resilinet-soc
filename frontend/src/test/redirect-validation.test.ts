import { describe, expect, it } from "vitest";
import {
  DEFAULT_INTERNAL_LOCATION,
  formatInternalLocation,
  resolveSafeRedirectLocation,
} from "@/lib/redirect";

describe("Strict internal-route redirect validation", () => {
  it("accepts valid single-leading-slash routes and React Router location objects", () => {
    expect(resolveSafeRedirectLocation("/incidents")).toEqual({
      pathname: "/incidents",
      search: "",
      hash: "",
    });
    expect(
      formatInternalLocation(resolveSafeRedirectLocation("/incidents"))
    ).toBe("/incidents");

    const locationObj = {
      pathname: "/incidents",
      search: "?severity=high&status=open",
      hash: "#evidence",
    };
    expect(resolveSafeRedirectLocation(locationObj)).toEqual(locationObj);
    expect(
      formatInternalLocation(resolveSafeRedirectLocation(locationObj))
    ).toBe("/incidents?severity=high&status=open#evidence");
  });

  it("rejects protocol-relative // paths in both string and location objects", () => {
    expect(resolveSafeRedirectLocation("//evil.example")).toEqual(
      DEFAULT_INTERNAL_LOCATION
    );
    expect(resolveSafeRedirectLocation("///evil.example")).toEqual(
      DEFAULT_INTERNAL_LOCATION
    );
    expect(resolveSafeRedirectLocation("/%2f/evil.example")).toEqual(
      DEFAULT_INTERNAL_LOCATION
    );
    expect(
      resolveSafeRedirectLocation({
        pathname: "//evil.example",
        search: "",
        hash: "",
      })
    ).toEqual(DEFAULT_INTERNAL_LOCATION);
  });

  it("rejects absolute URLs and non-HTTP schemes", () => {
    for (const target of [
      "https://evil.example",
      "http://evil.example/incidents",
      "https:evil.example",
      "javascript:alert(1)",
      "data:text/html,<h1>x</h1>",
      { pathname: "https://evil.example", search: "", hash: "" },
    ]) {
      expect(resolveSafeRedirectLocation(target)).toEqual(
        DEFAULT_INTERNAL_LOCATION
      );
    }
  });

  it("rejects backslash-based alternatives", () => {
    for (const target of [
      "\\\\evil.example",
      "\\evil.example",
      "/\\evil.example",
      "\\/evil.example",
      "/%5cevil.example",
      { pathname: "\\\\evil.example", search: "", hash: "" },
      { pathname: "/\\evil.example", search: "", hash: "" },
      { pathname: "/incidents", search: "?next=\\\\evil.example", hash: "" },
    ]) {
      expect(resolveSafeRedirectLocation(target)).toEqual(
        DEFAULT_INTERNAL_LOCATION
      );
    }
  });

  it("rejects empty, non-string/object, control-character, whitespace, and malformed values", () => {
    for (const target of [
      "",
      "   ",
      null,
      undefined,
      123,
      ["/incidents"],
      " /incidents",
      "/incidents ",
      "/incidents\r\n",
      "/incidents\nInjected",
      "/incidents\t",
      "/incidents\u0000",
      "/%0aevil",
      "/%E0%A4%A",
      "/login",
      "/login?foo=1",
      { pathname: 42 },
      { pathname: "/incidents", search: "no-leading-question", hash: "" },
      { pathname: "/incidents", search: "", hash: "no-leading-hash" },
      { pathname: "/incidents", search: "?a=\t1", hash: "" },
      { pathname: "/incidents", search: "", hash: "#x\n" },
    ]) {
      expect(resolveSafeRedirectLocation(target)).toEqual(
        DEFAULT_INTERNAL_LOCATION
      );
    }
  });
});
