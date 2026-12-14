defmodule Sipper.SessionTimer do
  @moduledoc false

  alias Sipper.{Error, Message}

  @type config ::
          :disabled
          | [
              mode: :supported | :required,
              interval: pos_integer(),
              min_se: pos_integer(),
              refresher: :local | :negotiate,
              reuse_local_offer: boolean()
            ]
  @defaults [
    mode: :supported,
    interval: 1800,
    min_se: 90,
    refresher: :negotiate,
    reuse_local_offer: false
  ]

  @spec validate(term()) :: :ok | {:error, Error.t()}
  def validate(:disabled), do: :ok

  def validate(opts) do
    if Keyword.keyword?(opts) and Keyword.keys(opts) -- Keyword.keys(@defaults) == [] and
         valid?(Keyword.merge(@defaults, opts)),
       do: :ok,
       else: {:error, Error.new(:invalid_option, :admit)}
  end

  @spec valid?(keyword()) :: boolean()
  defp valid?(opts) do
    opts[:mode] in [:supported, :required] and opts[:refresher] in [:local, :negotiate] and
      is_boolean(opts[:reuse_local_offer]) and is_integer(opts[:interval]) and
      is_integer(opts[:min_se]) and interval?(opts[:interval], opts[:min_se])
  end

  # RFC 4028 §§4–7.1.
  @spec interval?(integer(), integer()) :: boolean()
  def interval?(interval, minimum),
    do: interval >= minimum and minimum >= 90

  @spec initial(config(), pos_integer() | nil) :: [{binary(), binary()}]
  def initial(:disabled, _), do: []

  def initial(config, raised) do
    opts = Keyword.merge(@defaults, config)
    interval = raised || opts[:interval]
    minimum = raised || opts[:min_se]
    role = if opts[:refresher] == :local, do: ";refresher=uac", else: ""
    required = if opts[:mode] == :required, do: [{"Require", "timer"}], else: []

    [
      {"Supported", "timer"},
      {"Session-Expires", "#{interval}#{role}"},
      {"Min-SE", Integer.to_string(minimum)} | required
    ]
  end

  @spec retry?(0..2, pos_integer(), non_neg_integer()) :: boolean()
  def retry?(2, _, _), do: false
  def retry?(_, old, candidate), do: candidate > old

  @spec retry(Message.t(), Message.t(), 0..2) :: {:ok, pos_integer()} | :error
  def retry(invite, response, count) do
    with old when is_integer(old) <- seconds(Message.get_all(invite, "Session-Expires")),
         candidate when is_integer(candidate) <- seconds(Message.get_all(response, "Min-SE")),
         true <- retry?(count, old, candidate) do
      {:ok, candidate}
    else
      _ -> :error
    end
  end

  @type role :: :local | :remote
  @type grant :: {pos_integer(), role()} | :off | :invalid
  @typep params :: %{optional(binary()) => binary() | nil}

  @spec role(:uac | :uas, role()) :: role()
  def role(:uac, role), do: role
  def role(:uas, role), do: if(role == :local, do: :remote, else: :local)

  @spec allowed?(:required | :supported, :local | :negotiate, boolean()) :: boolean()
  def allowed?(mode, :local, false), do: mode != :required
  def allowed?(_, _, _), do: true

  @spec admit(config(), boolean()) :: :ok | {:error, Error.t()}
  def admit(:disabled, _), do: :ok

  def admit(config, update) do
    opts = Keyword.merge(@defaults, config)

    if allowed?(opts[:mode], opts[:refresher], update or opts[:reuse_local_offer]),
      do: :ok,
      else: {:error, Error.new(:invalid_option, :admit)}
  end

  @spec tagged?(Message.t(), binary()) :: boolean()
  def tagged?(message, field) do
    message
    |> Message.get_all(field)
    |> Enum.flat_map(&:binary.split(&1, ",", [:global]))
    |> Enum.any?(&(Message.ascii_downcase(Message.trim_ows(&1)) == "timer"))
  end

  @spec grant(config(), Message.t(), Message.t()) :: grant()
  def grant(:disabled, _, _), do: :off

  def grant(config, request, response) do
    case Message.get_all(response, "Session-Expires") do
      [] ->
        if config[:mode] == :required or tagged?(response, "Require"), do: :invalid, else: :off

      fields ->
        parse_grant(request, fields)
    end
  end

  @spec parse_grant(Message.t(), [binary()]) :: grant()
  defp parse_grant(request, fields) do
    with {seconds, %{"refresher" => value}} when is_binary(value) <- parse(fields),
         floor when is_integer(floor) <- seconds(Message.get_all(request, "Min-SE")),
         ceiling when is_integer(ceiling) <- seconds(Message.get_all(request, "Session-Expires")),
         true <- seconds >= floor and seconds <= ceiling,
         name when name in ["uac", "uas"] <- Message.ascii_downcase(value) do
      {seconds, role(:uac, if(name == "uac", do: :local, else: :remote))}
    else
      _ -> :invalid
    end
  end

  @spec seconds([binary()]) :: non_neg_integer() | nil
  defp seconds(fields) do
    case parse(fields) do
      {seconds, _} -> seconds
      _ -> nil
    end
  end

  # RFC 4028 §§4–5 and RFC 3261 §§7.3.1, 25.1. Reject malformed or
  # duplicate parameters even when the extension itself is unknown.
  @spec parse([binary()]) :: {non_neg_integer(), params()} | :error
  defp parse([field]) do
    [value | rest] = Message.split_unquoted(field, ?;)
    digits = Message.trim_ows(value)

    with true <- Regex.match?(~r/\A[0-9]+\z/, digits),
         params when is_map(params) <- Enum.reduce_while(rest, %{}, &parameter/2) do
      {String.to_integer(digits), params}
    else
      _ -> :error
    end
  end

  defp parse(_), do: :error

  @token ~r/\A[a-zA-Z0-9.!%*_+`'~-]+\z/
  @quoted ~r/\A"(?:[\x09\x20\x21\x23-\x5b\x5d-\xff]|\\[\x00-\x09\x0b\x0c\x0e-\x7f])*"\z/
  @spec parameter(binary(), params()) :: {:cont, params()} | {:halt, :error}
  defp parameter(field, params) do
    [raw | tail] = :binary.split(field, "=")
    key = Message.ascii_downcase(Message.trim_ows(raw))
    value = if tail != [], do: Message.trim_ows(hd(tail))

    if Regex.match?(@token, key) and not Map.has_key?(params, key) and valid_value?(value),
      do: {:cont, Map.put(params, key, value)},
      else: {:halt, :error}
  end

  @spec valid_value?(binary() | nil) :: boolean()
  defp valid_value?(nil), do: true

  defp valid_value?("[" <> rest) do
    with true <- String.ends_with?(rest, "]"),
         ip = binary_part(rest, 0, byte_size(rest) - 1),
         {:ok, _} <- :inet.parse_ipv6_address(:binary.bin_to_list(ip)) do
      true
    else
      _ -> false
    end
  end

  defp valid_value?(value), do: Regex.match?(@token, value) or Regex.match?(@quoted, value)
end
