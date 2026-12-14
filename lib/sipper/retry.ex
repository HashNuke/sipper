defmodule Sipper.Retry do
  @moduledoc """
  Bounded account-wide destination suppression.

  RFC 3261 sections 20.33 and 21.5.4. Only a positive Retry-After on a 503
  suppresses a destination across probes. API-001 keeps at most 256 live
  transport addresses per account, with monotonic millisecond expiries.
  """

  @type key ::
          {:udp | :tcp | :tls, :inet.ip_address(), :inet.port_number()}
          | {:inet.ip_address(), :inet.port_number()}
  @type t :: %{optional(key()) => integer()}
  @type destination :: %{
          required(:address) => :inet.ip_address(),
          required(:port) => :inet.port_number(),
          optional(:transport) => :udp | :tcp | :tls
        }

  @typep failure :: {:error, Sipper.Error.t()}
  @doc false
  @spec suppressed_result(failure() | nil, failure()) :: failure()
  def suppressed_result(nil, fallback), do: fallback
  def suppressed_result(previous, _fallback), do: previous

  @default_ttl 30_000

  @doc false
  @spec over_capacity?(non_neg_integer()) :: boolean()
  def over_capacity?(count), do: count > 256

  @doc false
  @spec positive_delay?(non_neg_integer()) :: boolean()
  def positive_delay?(seconds), do: seconds > 0

  # RFC 3261 §25.1. A comment may nest or contain quoted pairs. Validate
  # the entire field, including duration and extension parameters, before
  # trusting a decimal prefix. Duplicate headers are not a single delay.
  @retry_after ~r"""
  \A[ \t]*([0-9]+)[ \t]*
  (?<comment>\((?:[^()\\]++|\\.|(?&comment))*\))?
  ((?:
    [ \t]*;[ \t]*
    (?:
      duration[ \t]*=[ \t]*[0-9]+
      |
      (?!duration(?=[ \t;=]|\z))[-a-z0-9.!%*_+\x60'~]+
      (?:[ \t]*=[ \t]*(?:[-a-z0-9.!%*_+\x60'~]+|\[[0-9a-f:.]+\]|"(?:[^"\\]++|\\.)*"))?
    )
  )*)[ \t]*\z
  """ix

  @doc false
  @spec parameters(binary()) :: binary() | nil
  def parameters(value) do
    case Regex.run(@retry_after, value, capture: [3]) do
      [suffix] -> suffix
      _ -> nil
    end
  end

  @doc false
  @spec delay_seconds([binary()]) :: pos_integer() | nil
  def delay_seconds([value]) do
    with [digits] <- Regex.run(@retry_after, value, capture: [1]),
         seconds = String.to_integer(digits),
         true <- positive_delay?(seconds) do
      seconds
    else
      _invalid -> nil
    end
  end

  def delay_seconds(_fields), do: nil

  @doc false
  @spec key(destination()) :: key()
  def key(%{transport: transport, address: ip, port: port}), do: {transport, ip, port}
  def key(%{address: ip, port: port}), do: {ip, port}

  @doc "Marks a destination unavailable until `now + ttl`."
  @spec suppress(t(), key(), integer(), pos_integer()) :: t()
  def suppress(suppressed, key, now, ttl \\ @default_ttl) when is_integer(now) and ttl > 0 do
    entries = suppressed |> prune(now) |> Map.put(key, expiry(now, ttl))

    if over_capacity?(map_size(entries)) do
      {first, _expiry} = Enum.min_by(entries, fn {_key, at} -> at end)
      Map.delete(entries, first)
    else
      entries
    end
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
  @spec filter([destination()], t(), integer()) :: [destination()]
  def filter(candidates, suppressed, now) do
    Enum.reject(candidates, fn candidate ->
      active?(suppressed, key(candidate), now)
    end)
  end

  @doc "Seconds to the first eligible destination in a fully suppressed set."
  @spec wait_seconds([destination()], t(), integer()) :: pos_integer() | nil
  def wait_seconds([], _suppressed, _now), do: nil

  def wait_seconds(candidates, suppressed, now) do
    first = candidates |> Enum.map(&Map.fetch!(suppressed, key(&1))) |> Enum.min()
    div(first - now + 999, 1_000)
  end
end
