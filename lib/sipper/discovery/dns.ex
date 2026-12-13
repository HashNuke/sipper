defmodule Sipper.Discovery.DNS do
  @moduledoc """
  `:inet_res` adapter for the `Sipper.Discovery` seam.

  Returns typed records with TTL and maps absence to `:nodata` or `:nxdomain`
  and temporary resolver errors to `:temporary`. Nameservers, timeout and retry
  count are injectable for isolated tests; no public resolver is used unless
  configured.
  """

  alias Sipper.Discovery

  @type opts :: [
          nameservers: [{:inet.ip_address(), :inet.port_number()}],
          timeout: pos_integer(),
          retry: non_neg_integer(),
          usevc: boolean()
        ]

  @doc "Builds a resolver closure for `Sipper.Discovery.resolve/2`."
  @spec resolver(opts()) :: Discovery.resolver()
  def resolver(opts \\ []) do
    fn name, type -> resolve(name, type, opts) end
  end

  @doc "Resolves one name and type through `:inet_res`."
  @spec resolve(binary(), Discovery.rr_type(), opts()) ::
          {:ok, [Discovery.record()]} | {:error, :nodata | :nxdomain | :temporary}
  def resolve(name, type, opts \\ []) when is_binary(name) do
    usevc = Keyword.get(opts, :usevc, false)

    query_opts =
      opts
      |> Keyword.take([:nameservers, :timeout, :retry, :usevc])
      |> Keyword.put_new(:timeout, 2_000)
      |> Keyword.put_new(:retry, 1)
      |> Keyword.put_new(:usevc, usevc)

    case :inet_res.resolve(String.to_charlist(name), :in, type, query_opts) do
      {:ok, {:dns_rec, _header, _questions, answers, _authority, _additional}} ->
        records = Enum.flat_map(answers, &record(&1, type))

        if records == [], do: {:error, :nodata}, else: {:ok, records}

      {:error, :nxdomain} ->
        {:error, :nxdomain}

      {:error, :formerr} when not usevc ->
        resolve(name, type, Keyword.put(opts, :usevc, true))

      {:error, :truncated} when not usevc ->
        resolve(name, type, Keyword.put(opts, :usevc, true))

      {:error, :servfail} ->
        {:error, :temporary}

      {:error, :timeout} ->
        {:error, :temporary}

      {:error, _other} ->
        {:error, :temporary}
    end
  end

  @spec record(tuple(), Discovery.rr_type()) :: [Discovery.record()]
  defp record({:dns_rr, _domain, type, _class, _cnt, ttl, data, _tm, _bm, _func}, type) do
    [typed(type, data, ttl)]
  end

  defp record(_rr, _type), do: []

  @spec typed(Discovery.rr_type(), term(), non_neg_integer()) :: Discovery.record()
  defp typed(:naptr, {order, preference, flags, services, regexp, replacement}, ttl) do
    %{
      type: :naptr,
      order: order,
      preference: preference,
      flags: to_binary(flags),
      services: to_binary(services),
      regexp: to_binary(regexp),
      replacement: to_binary(replacement) |> trim_dot(),
      ttl: ttl
    }
  end

  defp typed(:srv, {priority, weight, port, target}, ttl) do
    %{
      type: :srv,
      priority: priority,
      weight: weight,
      port: port,
      target: to_binary(target) |> trim_dot(),
      ttl: ttl
    }
  end

  defp typed(type, address, ttl) when type in [:a, :aaaa] do
    %{type: type, address: address, ttl: ttl}
  end

  @spec to_binary(charlist() | binary() | nil) :: binary()
  defp to_binary(nil), do: ""
  defp to_binary(value) when is_binary(value), do: value
  defp to_binary(value) when is_list(value), do: List.to_string(value)

  @spec trim_dot(binary()) :: binary()
  defp trim_dot("." = root), do: root
  defp trim_dot(value), do: String.trim_trailing(value, ".")
end
