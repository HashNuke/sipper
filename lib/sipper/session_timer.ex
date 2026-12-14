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

  # RFC 4028 §§4–7.1. Use the same delta-seconds range as registration.
  @spec interval?(integer(), integer()) :: boolean()
  def interval?(interval, minimum),
    do: interval >= minimum and minimum >= 90 and interval <= 4_294_967_295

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

  @spec seconds([binary()]) :: non_neg_integer() | nil
  defp seconds([field]) do
    {value, _} = Message.parameters(field)

    case Sipper.BindingGrant.seconds([Message.trim_ows(value)]) do
      n when is_integer(n) -> n
      _ -> nil
    end
  end

  defp seconds(_), do: nil
end
