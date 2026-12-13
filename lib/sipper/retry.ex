defmodule Sipper.Retry do
  @moduledoc """
  Bounded account-wide destination suppression.

  RFC 3261 section 21.5.4 allows a client to treat a failed server as
  unavailable for a bounded time. Suppression is keyed by transport address,
  never by a DNS target or certificate identity, and expires monotonically.
  """

  @type key :: {:inet.ip_address(), :inet.port_number()}
  @type t :: %{optional(key()) => integer()}

  @default_ttl 30_000

  @doc "Marks a destination unavailable until `now + ttl`."
  @spec suppress(t(), key(), integer(), pos_integer()) :: t()
  def suppress(suppressed, key, now, ttl \\ @default_ttl) when is_integer(now) and ttl > 0 do
    Map.put(suppressed, key, expiry(now, ttl))
  end

  @doc "Returns the monotonic expiry for a suppression."
  @spec expiry(integer(), pos_integer()) :: integer()
  def expiry(now, ttl), do: now + ttl

  @doc "True before the monotonic expiry."
  @spec active_at?(integer(), integer()) :: boolean()
  def active_at?(expiry, now), do: expiry > now

  @doc "True while the destination suppression has not expired."
  @spec active?(t(), key(), integer()) :: boolean()
  def active?(suppressed, key, now), do: active_at?(Map.get(suppressed, key, now), now)

  @doc "Drops expired entries."
  @spec prune(t(), integer()) :: t()
  def prune(suppressed, now) do
    suppressed
    |> Enum.reject(fn {_key, expiry} -> expiry <= now end)
    |> Map.new()
  end

  @doc "Removes candidates whose destination is still suppressed."
  @spec filter([map()], t(), integer()) :: [map()]
  def filter(candidates, suppressed, now) do
    Enum.reject(candidates, fn candidate ->
      active?(suppressed, {candidate.address, candidate.port}, now)
    end)
  end
end
