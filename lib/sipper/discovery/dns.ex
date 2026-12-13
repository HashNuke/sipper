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
      {:ok, {:dns_rec, _header, _questions, answers, _authority, additional}} ->
        answer_records(name, type, answers ++ additional)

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

  @spec answer_records(binary(), Discovery.rr_type(), [tuple()]) ::
          {:ok, [Discovery.record()]} | {:error, :nodata | :temporary}
  defp answer_records(name, type, answers) do
    case authorized_names(name, answers) do
      {:ok, authorized} ->
        records =
          answers
          |> Enum.filter(&(owner(&1) in authorized))
          |> Enum.flat_map(&record(&1, type))

        if records == [], do: {:error, :nodata}, else: {:ok, records}

      :cycle ->
        {:error, :temporary}
    end
  end

  # API-001: accept only answers for the question or an authorized CNAME
  # chain. Additional records and unrelated owners are ignored. A cycle is a
  # temporary resolver failure.
  @spec authorized_names(binary(), [tuple()]) :: {:ok, MapSet.t()} | :cycle
  defp authorized_names(name, answers) do
    aliases =
      Enum.flat_map(answers, fn
        {:dns_rr, owner, :cname, _class, _count, _ttl, target, _tm, _bm, _func} ->
          [{normalize_name(owner), normalize_name(target)}]

        _other ->
          []
      end)

    follow_alias(normalize_name(name), aliases, MapSet.new([normalize_name(name)]))
  end

  @spec follow_alias(binary(), [{binary(), binary()}], MapSet.t()) ::
          {:ok, MapSet.t()} | :cycle
  defp follow_alias(current, aliases, seen) do
    case List.keyfind(aliases, current, 0) do
      nil ->
        {:ok, seen}

      {_owner, target} ->
        if MapSet.member?(seen, target) do
          :cycle
        else
          follow_alias(target, aliases, MapSet.put(seen, target))
        end
    end
  end

  @spec owner(tuple()) :: binary()
  defp owner({:dns_rr, owner, _type, _class, _count, _ttl, _data, _tm, _bm, _func}),
    do: normalize_name(owner)

  defp owner(_rr), do: ""

  @spec normalize_name(charlist() | binary()) :: binary()
  defp normalize_name(name) do
    name
    |> to_string()
    |> String.trim_trailing(".")
    |> String.downcase()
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
