import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient, type UseQueryOptions } from "@tanstack/react-query";
import { useSearchParams } from "react-router";
import { ApiError, get, request, type Reply } from "@/services/api";
import { useOrgId } from "@/stores/session";
import { toast } from "@/stores/ui";

type Options<T> = Omit<UseQueryOptions<T, ApiError>, "queryKey" | "queryFn">;

/** Reads one path. The organisation is part of the key, so nothing from one tenant shows after a switch. */
export function useApi<T>(path: string | null, options: Options<T> = {}) {
  const org = useOrgId();
  return useQuery<T, ApiError>({ queryKey: [org, path], queryFn: ({ signal }) => get<T>(path!, signal), enabled: path !== null, ...options });
}

/** A cursor-paged list, flattened. */
export function useList<T>(path: string | null, options: { refetchInterval?: number } = {}) {
  const org = useOrgId();
  const q = useInfiniteQuery<Reply<T[]>, ApiError, { pages: Reply<T[]>[] }, unknown[], string | null>({
    queryKey: [org, path, "list"],
    initialPageParam: null,
    queryFn: ({ pageParam, signal }) => request<T[]>("GET", pageParam ? `${path}${path!.includes("?") ? "&" : "?"}cursor=${encodeURIComponent(pageParam)}` : path!, undefined, signal),
    getNextPageParam: (last) => (last.page?.has_more ? last.page.cursor : undefined),
    enabled: path !== null,
    placeholderData: keepPreviousData,
    ...options,
  });
  return { ...q, rows: q.data?.pages.flatMap((p) => p.data) ?? [] };
}

/** Runs a change, says how it went, and refreshes every query whose path starts with one of `refresh`. */
export function useAct<TArgs, TResult = unknown>(run: (args: TArgs) => Promise<TResult>, options: { refresh?: string[]; done?: string | ((r: TResult) => string); onSuccess?: (r: TResult, a: TArgs) => void; quiet?: boolean } = {}) {
  const client = useQueryClient();
  return useMutation<TResult, ApiError, TArgs>({
    mutationFn: run,
    onSuccess: (result, args) => {
      if (options.done) toast("success", typeof options.done === "string" ? options.done : options.done(result));
      options.onSuccess?.(result, args);
    },
    onError: (error) => {
      if (!options.quiet) toast("error", error.message);
    },
    onSettled: () => {
      if (options.refresh) refreshPaths(client, options.refresh);
    },
  });
}

export function refreshPaths(client: ReturnType<typeof useQueryClient>, prefixes: string[]) {
  void client.invalidateQueries({ predicate: (q) => typeof q.queryKey[1] === "string" && prefixes.some((p) => (q.queryKey[1] as string).startsWith(p)) });
}

/** Filters live in the address bar, so a link shows a colleague the same view. */
export function useFilters<K extends string>(names: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const values = Object.fromEntries(names.map((n) => [n, params.get(n) ?? ""])) as Record<K, string>;
  const set = (name: K, value: string) =>
    setParams((old) => {
      const next = new URLSearchParams(old);
      if (value) next.set(name, value);
      else next.delete(name);
      return next;
    }, { replace: true });
  const clear = () => setParams((old) => {
    const next = new URLSearchParams(old);
    names.forEach((n) => next.delete(n));
    return next;
  }, { replace: true });
  return { values, set, clear, active: names.filter((n) => values[n]).length };
}
