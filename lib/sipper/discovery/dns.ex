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
  @spec resolve(binary(), Discovery.rr_type(), opts()) :: Discovery.answer()
  def resolve(name, type, opts \\ []) when is_binary(name) do
    initial = normalize_name(name)
    query(initial, type, opts, %{seen: MapSet.new([initial]), ttl: nil})
  end

  @typep path :: %{seen: MapSet.t(binary()), ttl: non_neg_integer() | nil}

  @spec query(binary(), Discovery.rr_type(), opts(), path()) :: Discovery.answer()
  defp query(name, type, opts, path) do
    query_opts =
      opts
      |> Keyword.take([:nameservers, :timeout, :retry, :usevc])
      |> Keyword.put_new(:timeout, 2_000)
      |> Keyword.put_new(:retry, 1)
      |> Keyword.put_new(:usevc, false)

    case :inet_res.resolve(
           String.to_charlist(name <> "."),
           :in,
           type,
           query_opts,
           query_opts[:timeout]
         ) do
      {:ok, {:dns_rec, header, _questions, answers, _authority, additional}}
      when elem(header, 5) == false ->
        answer_records(name, type, opts, path, answers, additional)

      {:error, :nxdomain} ->
        {:error, :nxdomain}

      # OTP can report a UDP TC response with an empty answer as :formerr.
      # Retry the same question once over TCP, never an alternate service.
      {:error, reason} when reason in [:truncated, :formerr] ->
        if query_opts[:usevc],
          do: {:error, :temporary},
          else: query(name, type, Keyword.put(opts, :usevc, true), path)

      _failure ->
        {:error, :temporary}
    end
  end

  # RFC 1034 §§3.6.2, 5.3.3 and RFC 2181 §5.4.1. Only the answer
  # section can authorize a new name. Never merge an answer RRset with
  # lower-ranked additional data. A follow-up keeps the private resolver.
  @doc false
  @spec use_additional?(boolean(), boolean()) :: boolean()
  def use_additional?(_alias_present, true), do: false
  def use_additional?(alias_present, false), do: alias_present

  @spec answer_records(binary(), Discovery.rr_type(), opts(), path(), [tuple()], [tuple()]) ::
          Discovery.answer()
  defp answer_records(name, type, opts, path, answers, additional) do
    with {:ok, target, path} <- follow_alias(name, answers, path) do
      direct = records_for(answers, target, type)

      records =
        if type in [:a, :aaaa] and use_additional?(target != name, direct != []),
          do: records_for(additional, target, type),
          else: direct

      finish_answer(records, target, name, type, opts, path)
    end
  end

  @spec finish_answer(
          [Discovery.dns_record()],
          binary(),
          binary(),
          Discovery.rr_type(),
          opts(),
          path()
        ) ::
          Discovery.answer()
  defp finish_answer([], name, name, _type, _opts, _path), do: {:error, :nodata}

  defp finish_answer([], target, _name, type, opts, path) do
    if Discovery.reserve_alias_question?(),
      do: query(target, type, opts, path),
      else: {:error, :temporary}
  end

  defp finish_answer(records, _target, _name, _type, _opts, path) do
    {:ok, Enum.map(records, fn record -> %{record | ttl: chain_ttl(path.ttl, record.ttl)} end)}
  end

  @spec chain_ttl(non_neg_integer() | nil, non_neg_integer()) :: non_neg_integer()
  defp chain_ttl(nil, ttl), do: ttl
  defp chain_ttl(previous, ttl), do: min(previous, ttl)

  @spec records_for([tuple()], binary(), Discovery.rr_type()) :: [Discovery.dns_record()]
  defp records_for(records, target, type) do
    records |> Enum.filter(&(owner(&1) == target)) |> Enum.flat_map(&record(&1, type))
  end

  @spec follow_alias(binary(), [tuple()], path()) ::
          {:ok, binary(), path()} | {:error, :temporary}
  defp follow_alias(name, answers, path) do
    aliases =
      for {:dns_rr, source, :cname, :in, _, ttl, target, _, _, _} <- answers,
          normalize_name(source) == name,
          do: {normalize_name(target), ttl}

    case Enum.uniq(aliases) do
      [] -> {:ok, name, path}
      [{target, ttl}] -> advance_alias(target, ttl, answers, path)
      _conflicting -> {:error, :temporary}
    end
  end

  @spec advance_alias(binary(), non_neg_integer(), [tuple()], path()) ::
          {:ok, binary(), path()} | {:error, :temporary}
  defp advance_alias(target, ttl, answers, path) do
    if target == "" or MapSet.member?(path.seen, target) or
         not Discovery.within_budget?(:questions, MapSet.size(path.seen) + 1) do
      {:error, :temporary}
    else
      path = %{seen: MapSet.put(path.seen, target), ttl: chain_ttl(path.ttl, ttl)}
      follow_alias(target, answers, path)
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

  @spec record(tuple(), Discovery.rr_type()) :: [Discovery.dns_record()]
  defp record({:dns_rr, _domain, type, :in, _cnt, ttl, data, _tm, _bm, _func}, type) do
    [typed(type, data, ttl)]
  end

  defp record(_rr, _type), do: []

  @spec typed(Discovery.rr_type(), term(), non_neg_integer()) :: Discovery.dns_record()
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
