defmodule Sipper.Message do
  @moduledoc """
  A SIP message with ordered header fields and an opaque body.

  Header names are preserved exactly as received, including compact forms.
  Lookups are case-insensitive and understand the compact names registered
  for SIP. Unknown header names and parameter values remain binaries.

  `parse/2` returns:

    * `{:ok, message, rest}` when a complete message is available
    * `{:incomplete, needed}` when a stream needs more bytes
    * `{:error, reason}` for malformed input or configured limit violations

  The body is never interpreted. Its length comes from Content-Length (or,
  for a datagram without Content-Length, from the end of the datagram).
  """

  @type header :: {binary(), binary()}
  @type t :: %__MODULE__{
          method: binary() | nil,
          request_uri: binary() | nil,
          status: non_neg_integer() | nil,
          reason: binary() | nil,
          version: binary() | nil,
          headers: [header()],
          body: binary()
        }

  defstruct method: nil,
            request_uri: nil,
            status: nil,
            reason: nil,
            version: nil,
            headers: [],
            body: ""

  @compact %{
    "i" => "call-id",
    "m" => "contact",
    "e" => "content-encoding",
    "l" => "content-length",
    "c" => "content-type",
    "f" => "from",
    "s" => "subject",
    "k" => "supported",
    "t" => "to",
    "v" => "via",
    "x" => "session-expires",
    "r" => "refer-to",
    "o" => "event"
  }

  @default_limits %{
    max_start_line: 1_024,
    max_header_line: 8_192,
    max_headers: 200,
    max_header_bytes: 65_536,
    max_body: 1_048_576,
    max_pending: 1_200_000
  }

  @doc "Creates an empty request."
  @spec request(binary(), binary()) :: t()
  def request(method, request_uri) when is_binary(method) and is_binary(request_uri) do
    %__MODULE__{method: method, request_uri: request_uri, version: "SIP/2.0"}
  end

  @doc "Creates an empty response."
  @spec response(integer(), binary()) :: t()
  def response(status, reason) when is_integer(status) and is_binary(reason) do
    %__MODULE__{status: status, reason: reason, version: "SIP/2.0"}
  end

  @spec response(integer()) :: t()
  def response(status) when is_integer(status) do
    %__MODULE__{status: status, reason: reason_phrase(status), version: "SIP/2.0"}
  end

  @spec response(t(), integer(), binary()) :: t()
  def response(request, status, reason) do
    response(request, status, reason, [])
  end

  @doc """
  Builds a response to `request` with the mandatory correlation headers.

  Extra headers are appended after the copied ones and before Content-Length.
  """
  @spec response(t(), integer(), binary(), [header()]) :: t()
  def response(request, status, reason, extra_headers) do
    copied =
      ["Via", "From", "To", "Call-ID", "CSeq"]
      |> Enum.flat_map(fn name ->
        Enum.map(get_all(request, name), &{header_name(request, name), &1})
      end)

    response = %__MODULE__{
      status: status,
      reason: reason || reason_phrase(status),
      version: "SIP/2.0",
      headers: copied ++ extra_headers
    }

    put_content_length(response)
  end

  @spec request?(t()) :: boolean()
  def request?(%__MODULE__{method: method}) when is_binary(method), do: true
  def request?(%__MODULE__{}), do: false

  @spec response?(t()) :: boolean()
  def response?(%__MODULE__{status: status}) when is_integer(status), do: true
  def response?(%__MODULE__{}), do: false

  @spec header_name(t(), binary()) :: binary()
  defp header_name(message, name) do
    Enum.find_value(message.headers, name, fn {header, _value} ->
      if normalize_name(header) == normalize_name(name), do: header
    end)
  end

  @doc "Returns the canonical lower-case form of a header name."
  @spec normalize_name(binary()) :: binary()
  def normalize_name(name) when is_binary(name) do
    down = ascii_downcase(name)
    Map.get(@compact, down, down)
  end

  @doc false
  @spec ascii_downcase(binary()) :: binary()
  def ascii_downcase(binary) when is_binary(binary) do
    for <<byte <- binary>>, into: <<>> do
      <<if(byte in ?A..?Z, do: byte + 32, else: byte)>>
    end
  end

  @doc "Returns the first value for `name`, or nil."
  @spec get(t(), binary()) :: binary() | nil
  def get(%__MODULE__{headers: headers}, name) do
    wanted = normalize_name(name)

    Enum.find_value(headers, fn {header, value} ->
      if normalize_name(header) == wanted, do: value
    end)
  end

  @doc "Returns every value for `name` in field order."
  @spec get_all(t(), binary()) :: [binary()]
  def get_all(%__MODULE__{headers: headers}, name) do
    wanted = normalize_name(name)

    for {header, value} <- headers, normalize_name(header) == wanted, do: value
  end

  @doc "Appends a header field, preserving order and any compact form."
  @spec add(t(), binary(), binary()) :: t()
  def add(%__MODULE__{headers: headers} = message, name, value)
      when is_binary(name) and is_binary(value) do
    %{message | headers: headers ++ [{name, value}]}
  end

  @doc "Replaces all occurrences of `name` with one field at the first position."
  @spec put(t(), binary(), binary()) :: t()
  def put(message, name, value) when is_binary(name) and is_binary(value) do
    wanted = normalize_name(name)

    {headers, replaced?} =
      Enum.reduce(message.headers, {[], false}, fn {header, _old} = field, {acc, replaced?} ->
        cond do
          normalize_name(header) != wanted ->
            {[field | acc], replaced?}

          replaced? ->
            {acc, true}

          true ->
            {[{header, value} | acc], true}
        end
      end)

    message =
      if replaced? do
        %{message | headers: Enum.reverse(headers)}
      else
        add(message, name, value)
      end

    message
  end

  @doc "Replaces only the first occurrence of `name`, keeping later fields."
  @spec put_first(t(), binary(), binary()) :: t()
  def put_first(message, name, value) when is_binary(name) and is_binary(value) do
    wanted = normalize_name(name)

    {headers, replaced?} =
      Enum.reduce(message.headers, {[], false}, fn {header, _old} = field, {acc, replaced?} ->
        cond do
          normalize_name(header) != wanted -> {[field | acc], replaced?}
          replaced? -> {[field | acc], true}
          true -> {[{header, value} | acc], true}
        end
      end)

    if replaced? do
      %{message | headers: Enum.reverse(headers)}
    else
      add(message, name, value)
    end
  end

  @doc "Removes every occurrence of `name`."
  @spec delete(t(), binary()) :: t()
  def delete(%__MODULE__{headers: headers} = message, name) do
    wanted = normalize_name(name)

    %{
      message
      | headers: Enum.reject(headers, fn {header, _} -> normalize_name(header) == wanted end)
    }
  end

  @doc "Replaces the body and sets Content-Type when one is supplied."
  @spec set_body(t(), binary(), binary() | nil) :: t()
  def set_body(%__MODULE__{} = message, body, content_type \\ nil) when is_binary(body) do
    message = %{message | body: body}

    message =
      if content_type do
        put(message, "Content-Type", content_type)
      else
        message
      end

    put_content_length(message)
  end

  @doc "Returns the body bytes exactly as carried by the message."
  @spec body(t()) :: binary()
  def body(%__MODULE__{body: body}), do: body

  @doc "Returns the first Via field value, splitting comma-separated values."
  @spec top_via_value(t()) :: binary() | nil
  def top_via_value(%__MODULE__{} = message) do
    case get(message, "Via") do
      nil -> nil
      value -> value |> split_unquoted(?,) |> hd() |> String.trim()
    end
  end

  @doc "Returns the value of the top Via branch parameter."
  @spec top_via_branch(t()) :: binary() | nil
  def top_via_branch(%__MODULE__{} = message) do
    case top_via_value(message) do
      nil -> nil
      via -> parameter(via, "branch")
    end
  end

  @doc "Returns the top Via sent-by host and port plus transport."
  @spec top_via_sent_by(t()) :: map() | nil
  def top_via_sent_by(%__MODULE__{} = message) do
    case top_via_value(message) do
      nil -> nil
      via -> parse_via(via)
    end
  end

  @doc """
  Returns the CSeq number and method, for example `{1, "INVITE"}`.
  """
  @spec cseq(t()) :: {integer(), binary()} | nil
  def cseq(%__MODULE__{} = message) do
    with value when is_binary(value) <- get(message, "CSeq"),
         [number, method] <- String.split(value, ~r/[ \t]+/, parts: 2),
         {number, ""} <- Integer.parse(number) do
      {number, String.trim(method)}
    else
      _ -> nil
    end
  end

  @doc "Returns true when this is a final (200-699) response."
  @spec final_response?(t()) :: boolean()
  def final_response?(%__MODULE__{status: status}) when is_integer(status), do: status >= 200
  def final_response?(%__MODULE__{}), do: false

  @doc "Returns true when this is a 2xx response."
  @spec success_response?(t()) :: boolean()
  def success_response?(%__MODULE__{status: status}),
    do: is_integer(status) and status in 200..299

  @doc """
  Checks the mandatory response headers needed before transaction processing.

  Malformed responses are dropped instead of reaching ACK construction or
  authentication. A missing top Via branch is also malformed for matching.
  """
  @spec valid_response?(t()) :: boolean()
  def valid_response?(%__MODULE__{status: status} = message) when is_integer(status) do
    Enum.all?(["Via", "From", "To", "Call-ID", "CSeq"], fn name -> get(message, name) != nil end) and
      cseq(message) != nil and top_via_branch(message) != nil
  end

  def valid_response?(_message), do: false

  @doc "Returns the To tag, or nil."
  @spec to_tag(t()) :: binary() | nil
  def to_tag(%__MODULE__{} = message), do: address_header_parameter(get(message, "To"), "tag")

  @doc "Returns the From tag, or nil."
  @spec from_tag(t()) :: binary() | nil
  def from_tag(%__MODULE__{} = message), do: address_header_parameter(get(message, "From"), "tag")

  @doc "Returns the Call-ID value, or nil."
  @spec call_id(t()) :: binary() | nil
  def call_id(%__MODULE__{} = message), do: get(message, "Call-ID")

  @doc "Parses one SIP message from a binary."
  @spec parse(binary(), keyword()) ::
          {:ok, t(), binary()} | {:incomplete, term()} | {:error, atom()}
  def parse(data, opts \\ []) when is_binary(data) do
    do_parse(data, opts)
  rescue
    ArgumentError -> {:error, :malformed_encoding}
  end

  @spec do_parse(binary(), keyword()) ::
          {:ok, t(), binary()} | {:incomplete, term()} | {:error, atom()}
  defp do_parse(data, opts) do
    framing = Keyword.get(opts, :framing, :stream)
    data = if framing == :stream, do: strip_leading_crlf(data), else: data

    with :ok <- check_pending(data, opts),
         {:ok, start_line, after_start} <- take_start_line(data, opts),
         {:ok, headers, body_part} <- take_headers(after_start, opts),
         {:ok, message, body_bytes} <- build(start_line, headers, body_part, framing, opts) do
      rest =
        case framing do
          :datagram -> ""
          :stream -> binary_part(body_part, body_bytes, byte_size(body_part) - body_bytes)
        end

      {:ok, message, rest}
    end
  end

  @doc "Parses exactly one complete message, raising on any error."
  @spec parse!(binary(), keyword()) :: t()
  def parse!(data, opts \\ []) do
    case parse(data, opts) do
      {:ok, message, _rest} ->
        message

      {:incomplete, needed} ->
        raise ArgumentError, "incomplete SIP message, need #{inspect(needed)}"

      {:error, reason} ->
        raise ArgumentError, "malformed SIP message: #{inspect(reason)}"
    end
  end

  @spec check_pending(binary(), keyword()) :: :ok | {:error, atom()}
  @spec strip_leading_crlf(binary()) :: binary()
  defp strip_leading_crlf(<<"\r\n", rest::binary>>), do: strip_leading_crlf(rest)
  defp strip_leading_crlf(data), do: data

  defp check_pending(data, opts) do
    if byte_size(data) > limit(opts, :max_pending) do
      {:error, :pending_too_large}
    else
      :ok
    end
  end

  @spec take_start_line(binary(), keyword()) ::
          {:ok, binary(), binary()} | {:incomplete, atom()} | {:error, atom()}
  defp take_start_line(data, opts) do
    case :binary.match(data, "\r\n") do
      :nomatch ->
        if byte_size(data) > limit(opts, :max_start_line) do
          {:error, :start_line_too_long}
        else
          {:incomplete, :start_line}
        end

      {pos, 2} ->
        if pos > limit(opts, :max_start_line) do
          {:error, :start_line_too_long}
        else
          line = binary_part(data, 0, pos)
          rest = binary_part(data, pos + 2, byte_size(data) - pos - 2)
          {:ok, line, rest}
        end
    end
  end

  # RFC 3420 §2 permits omitting the whole original body, even if a
  # length was retained. A present body still requires exact framing.
  @doc false
  @spec fragment_fields(binary()) :: {:ok, t()} | :error
  def fragment_fields(rest) do
    with {:ok, headers, body} <- take_headers(rest, []),
         {:ok, size} <- content_length(headers),
         true <- body == "" or byte_size(body) == size do
      {:ok, %__MODULE__{headers: headers, body: body}}
    else
      _ -> :error
    end
  end

  @spec take_headers(binary(), keyword()) ::
          {:ok, [header()], binary()} | {:incomplete, term()} | {:error, atom()}
  defp take_headers(rest, opts) do
    do_take_headers(rest, opts, [], 0, 0)
  end

  @spec do_take_headers(binary(), keyword(), [header()], non_neg_integer(), non_neg_integer()) ::
          {:ok, [header()], binary()} | {:incomplete, term()} | {:error, atom()}
  defp do_take_headers(data, opts, acc, bytes, count) do
    case :binary.match(data, "\r\n") do
      :nomatch -> incomplete_headers(data, opts)
      {0, 2} -> header_block_end(data, acc)
      {pos, 2} -> take_header_line(data, opts, acc, bytes, count, pos)
    end
  end

  @spec incomplete_headers(binary(), keyword()) :: {:incomplete, atom()} | {:error, atom()}
  defp incomplete_headers(data, opts) do
    if byte_size(data) > limit(opts, :max_header_line) do
      {:error, :header_line_too_long}
    else
      {:incomplete, :headers}
    end
  end

  @spec header_block_end(binary(), [header()]) :: {:ok, [header()], binary()}
  defp header_block_end(data, acc) do
    rest =
      if data == "\r\n" do
        ""
      else
        binary_part(data, 2, byte_size(data) - 2)
      end

    {:ok, Enum.reverse(acc), rest}
  end

  @spec take_header_line(
          binary(),
          keyword(),
          [header()],
          non_neg_integer(),
          non_neg_integer(),
          non_neg_integer()
        ) :: {:ok, [header()], binary()} | {:incomplete, term()} | {:error, atom()}
  defp take_header_line(data, opts, acc, bytes, count, pos) do
    cond do
      pos > limit(opts, :max_header_line) ->
        {:error, :header_line_too_long}

      bytes + pos + 2 > limit(opts, :max_header_bytes) ->
        {:error, :headers_too_large}

      count >= limit(opts, :max_headers) ->
        {:error, :too_many_headers}

      true ->
        line = binary_part(data, 0, pos)
        rest = binary_part(data, pos + 2, byte_size(data) - pos - 2)

        case add_header_line(acc, line) do
          {:ok, acc} -> do_take_headers(rest, opts, acc, bytes + pos + 2, count + 1)
          {:error, reason} -> {:error, reason}
        end
    end
  end

  @spec add_header_line([header()], binary()) :: {:ok, [header()]} | {:error, atom()}
  defp add_header_line([], line) do
    parse_header_line(line, [])
  end

  defp add_header_line([{name, value} | tail], <<first, _::binary>> = line)
       when first in [?\s, ?\t] do
    case trim_ows(line) do
      "" -> {:ok, [{name, value} | tail]}
      continued -> {:ok, [{name, value <> " " <> continued} | tail]}
    end
  end

  defp add_header_line(acc, line), do: parse_header_line(line, acc)

  @spec parse_header_line(binary(), [header()]) :: {:ok, [header()]} | {:error, atom()}
  defp parse_header_line(line, acc) do
    case :binary.split(line, ":") do
      [name, value] ->
        name = trim_ows(name)

        if byte_size(name) > 0 and valid_header_name?(name) do
          {:ok, [{name, trim_ows(value)} | acc]}
        else
          {:error, :invalid_header_name}
        end

      _ ->
        {:error, :malformed_header}
    end
  end

  @doc false
  @spec trim_ows(binary()) :: binary()
  def trim_ows(value), do: String.replace(value, ~r/\A[ \t]+|[ \t]+\z/, "")

  @spec valid_header_name?(binary()) :: boolean()
  defp valid_header_name?(name) do
    Enum.all?(:binary.bin_to_list(name), fn byte ->
      byte in ?a..?z or byte in ?A..?Z or byte in ?0..?9 or byte in ~c"-._!%*+`'~"
    end)
  end

  @spec build(binary(), [header()], binary(), :stream | :datagram, keyword()) ::
          {:ok, t(), non_neg_integer()} | {:incomplete, term()} | {:error, atom()}
  defp build(start_line, headers, body_part, framing, opts) do
    with {:ok, fields} <- start_line_fields(start_line),
         {:ok, content_length} <- content_length(headers),
         {:ok, body, consumed, rest_ok?} <-
           body_for(framing, body_part, content_length, opts) do
      if rest_ok? do
        message = %__MODULE__{
          method: fields.method,
          request_uri: fields.request_uri,
          status: fields.status,
          reason: fields.reason,
          version: fields.version,
          headers: headers,
          body: body
        }

        {:ok, message, consumed}
      else
        {:error, :truncated_body}
      end
    end
  end

  @spec start_line_fields(binary()) :: {:ok, map()} | {:error, atom()}
  defp start_line_fields(line) do
    case String.split(line, " ", parts: 3) do
      ["SIP/2.0", status, reason] ->
        case Integer.parse(status) do
          {code, ""} when code in 100..699 ->
            {:ok,
             %{method: nil, request_uri: nil, status: code, reason: reason, version: "SIP/2.0"}}

          _ ->
            {:error, :malformed_status_line}
        end

      [method, uri, "SIP/2.0"] when byte_size(method) > 0 and byte_size(uri) > 0 ->
        if valid_method?(method) do
          {:ok, %{method: method, request_uri: uri, status: nil, reason: nil, version: "SIP/2.0"}}
        else
          {:error, :malformed_request_line}
        end

      _ ->
        {:error, :malformed_start_line}
    end
  end

  @spec valid_method?(binary()) :: boolean()
  defp valid_method?(method), do: String.match?(method, ~r/^[A-Za-z][A-Za-z0-9.!%*_+`'~-]*$/)

  @spec content_length([header()]) :: {:ok, non_neg_integer() | nil} | {:error, atom()}
  defp content_length(headers) do
    values =
      for {name, value} <- headers, normalize_name(name) == "content-length", do: value

    case values do
      [] -> {:ok, nil}
      [value] -> parse_content_length(value)
      _duplicates -> {:error, :conflicting_content_length}
    end
  end

  @spec parse_content_length(binary()) :: {:ok, non_neg_integer()} | {:error, atom()}
  defp parse_content_length(value) do
    if String.match?(value, ~r/^[0-9]+$/) do
      case Integer.parse(value) do
        {length, ""} when length >= 0 -> {:ok, length}
        _ -> {:error, :invalid_content_length}
      end
    else
      {:error, :invalid_content_length}
    end
  end

  @spec body_for(:stream | :datagram, binary(), non_neg_integer() | nil, keyword()) ::
          {:ok, binary(), non_neg_integer(), true} | {:incomplete, term()} | {:error, atom()}
  defp body_for(:datagram, data, nil, opts) do
    if byte_size(data) > limit(opts, :max_body) do
      {:error, :body_too_large}
    else
      {:ok, data, byte_size(data), true}
    end
  end

  defp body_for(:datagram, data, length, opts) do
    cond do
      length > limit(opts, :max_body) -> {:error, :body_too_large}
      byte_size(data) < length -> {:error, :truncated_body}
      true -> {:ok, binary_part(data, 0, length), length, true}
    end
  end

  defp body_for(:stream, _data, nil, _opts), do: {:error, :missing_content_length}

  defp body_for(:stream, data, length, opts) do
    cond do
      length > limit(opts, :max_body) ->
        {:error, :body_too_large}

      byte_size(data) < length ->
        {:incomplete, {:body, length - byte_size(data)}}

      true ->
        {:ok, binary_part(data, 0, length), length, true}
    end
  end

  @spec limit(keyword(), atom()) :: non_neg_integer()
  defp limit(opts, name), do: Keyword.get(opts, name, Map.fetch!(@default_limits, name))

  @doc "Returns the Via and CSeq identity for a non-2xx ACK."
  @spec non_2xx_identity(binary(), integer()) :: %{via: binary(), cseq: integer()}
  def non_2xx_identity(via, cseq), do: %{via: via, cseq: cseq}

  @doc """
  Builds the ACK for a non-2xx final response.

  RFC 3261 section 17.1.1.3: the ACK reuses the original request's branch,
  Request-URI, Call-ID, From, Max-Forwards and Route fields, takes To from the
  response and keeps the CSeq number with the ACK method.
  """
  @spec ack_for_non_2xx(t(), t()) :: t() | nil
  def ack_for_non_2xx(%__MODULE__{} = request, %__MODULE__{} = response) do
    if get(response, "To") == nil do
      nil
    else
      {number, _method} = cseq(request) || {0, request.method}
      identity = non_2xx_identity(get(request, "Via"), number)

      ack =
        request("ACK", request.request_uri)
        |> add("Max-Forwards", get(request, "Max-Forwards") || "70")
        |> add("From", get(request, "From"))
        |> add("To", get(response, "To"))
        |> add("Call-ID", get(request, "Call-ID"))
        |> add("CSeq", Integer.to_string(identity.cseq) <> " ACK")

      ack =
        Enum.reduce(get_all(request, "Route"), ack, fn route, acc ->
          add(acc, "Route", route)
        end)

      ack = copy_auth_headers(request, ack)
      %{ack | headers: Sipper.AckFields.finalize(ack.headers, identity.via)}
    end
  end

  @spec copy_auth_headers(t(), t()) :: t()
  defp copy_auth_headers(source, target) do
    Enum.reduce(["Authorization", "Proxy-Authorization"], target, fn name, acc ->
      Enum.reduce(get_all(source, name), acc, fn value, inner -> add(inner, name, value) end)
    end)
  end

  @doc "Serializes a message, replacing or adding Content-Length for the body."
  @spec encode(t()) :: iodata()
  def encode(%__MODULE__{} = message) do
    message = put_content_length(message)
    start = [start_line(message), "\r\n"]
    headers = Enum.map(message.headers, fn {name, value} -> [name, ": ", value, "\r\n"] end)
    [start, headers, "\r\n", message.body]
  end

  @spec start_line(t()) :: iodata()
  defp start_line(%__MODULE__{method: method, request_uri: uri, version: version})
       when is_binary(method) do
    [method, " ", uri, " ", version]
  end

  defp start_line(%__MODULE__{status: status, reason: reason}) do
    ["SIP/2.0 ", Integer.to_string(status), " ", reason || reason_phrase(status)]
  end

  @spec put_content_length(t()) :: t()
  defp put_content_length(message) do
    length = Integer.to_string(byte_size(message.body))

    case Enum.find(message.headers, fn {name, _} -> normalize_name(name) == "content-length" end) do
      nil -> add(message, "Content-Length", length)
      _ -> put(message, "Content-Length", length)
    end
  end

  @doc "Parses the parameters of a header value into ordered `{name, value}` pairs."
  @spec parameters(binary()) :: {binary(), [{binary(), binary() | nil}]}
  def parameters(value) when is_binary(value) do
    case split_unquoted(value, ?;) do
      [first | params] ->
        {first, Enum.map(params, &parse_parameter/1)}

      [] ->
        {"", []}
    end
  end

  @doc "Returns the first parameter value with `name`, case-insensitively."
  @spec parameter(binary(), binary()) :: binary() | nil
  def parameter(value, name) when is_binary(value) and is_binary(name) do
    {_main, params} = parameters(value)
    wanted = String.downcase(name)

    Enum.find_value(params, fn {param, param_value} ->
      if String.downcase(param) == wanted, do: param_value
    end)
  end

  @doc "Parses one semicolon parameter, removing optional quotes."
  @spec parse_parameter(binary()) :: {binary(), binary() | nil}
  def parse_parameter(text) do
    text = String.trim(text)

    case :binary.split(text, "=") do
      [name, value] -> {String.trim(name), strip_quotes(String.trim_leading(value))}
      [name] -> {String.trim(name), nil}
    end
  end

  @spec strip_quotes(binary()) :: binary()
  defp strip_quotes("\"" <> rest) do
    case String.split(rest, "\"", parts: 2) do
      [value, ""] -> value
      [value, _rest] -> value
      _ -> rest
    end
  end

  defp strip_quotes(value), do: value

  @doc "Splits a header value on `separator`, ignoring separators in quoted strings."
  @spec split_unquoted(binary(), byte()) :: [binary()]
  def split_unquoted(value, separator) when is_binary(value) do
    do_split(value, separator, false, [], [])
    |> Enum.reverse()
    |> Enum.map(&IO.iodata_to_binary/1)
  end

  @spec do_split(binary(), byte(), boolean(), iolist(), [iolist()]) :: [iolist()]
  defp do_split(<<>>, _sep, _quoted, current, acc) do
    [Enum.reverse(current) | acc]
  end

  defp do_split(<<?\\, next, rest::binary>>, sep, quoted, current, acc) when quoted do
    do_split(rest, sep, quoted, [next, ?\\ | current], acc)
  end

  defp do_split(<<?", rest::binary>>, sep, quoted, current, acc) do
    do_split(rest, sep, not quoted, [?" | current], acc)
  end

  defp do_split(<<char, rest::binary>>, sep, quoted, current, acc) do
    if char == sep and not quoted do
      do_split(rest, sep, quoted, [], [Enum.reverse(current) | acc])
    else
      do_split(rest, sep, quoted, [char | current], acc)
    end
  end

  @doc "Parses the top Via value into its transport, host, port and parameters."
  # RFC 3261 §§20.42 and 25.1. SLASH and COLON permit surrounding
  # whitespace. Only an absent port has the default value.
  @via ~r{\ASIP[ \t]*/[ \t]*2\.0[ \t]*/[ \t]*([^ \t/]+)[ \t]+(\[[^\] \t]+\]|[^: \t\[\]]+)(?:[ \t]*:[ \t]*([0-9]+))?[ \t]*\z}i
  @spec parse_via(binary()) :: map() | nil
  def parse_via(value) do
    {main, params} = parameters(value)

    with [transport, host | suffix] <- Regex.run(@via, main, capture: :all_but_first),
         port when is_integer(port) <- via_port(suffix) do
      %{
        transport: String.upcase(transport),
        host:
          host |> String.trim_leading("[") |> String.trim_trailing("]") |> String.downcase(:ascii),
        port: port,
        sent_by: Enum.join([host | suffix], ":"),
        params: Map.new(params, fn {name, value} -> {String.downcase(name), value} end)
      }
    else
      _ -> nil
    end
  end

  @spec via_port([binary()]) :: 1..65_535 | nil
  defp via_port([]), do: 5060
  defp via_port([port]), do: port_string(port, nil)

  @doc "Splits a host or host:port value, understanding bracketed IPv6."
  @spec split_host_port(binary(), integer() | nil) :: {binary(), integer() | nil}
  def split_host_port("[" <> rest, default_port) do
    case :binary.split(rest, "]") do
      [host, ""] -> {host, default_port}
      [host, ":" <> port] -> {host, port_string(port, default_port)}
      _ -> {"[" <> rest, default_port}
    end
  end

  def split_host_port(text, default_port) do
    text = String.trim(text)

    case String.split(text, ":", parts: 2) do
      [host, port] -> {host, port_string(port, default_port)}
      [host] -> {host, default_port}
    end
  end

  @spec port_string(binary(), integer() | nil) :: integer() | nil
  defp port_string("", default), do: default

  defp port_string(value, default) do
    case Integer.parse(value) do
      {port, ""} when port in 1..65_535 -> port
      _ -> default
    end
  end

  @doc false
  # RFC 3261 §25.1. A tag is a token, never a generic quoted-string.
  @spec address_tags(binary()) :: [binary() | {:invalid, binary()}]
  def address_tags(value) do
    case Sipper.Address.parameter_source(value) do
      :invalid -> [{:invalid, ""}]
      source -> parse_address_tags(source)
    end
  end

  @spec parse_address_tags(binary()) :: [binary() | {:invalid, binary()}]
  defp parse_address_tags(source) do
    [_address | params] = split_unquoted(source, ?;)

    for param <- params,
        [name | rest] = :binary.split(param, "="),
        String.downcase(String.trim(name)) == "tag" do
      # Recognize a malformed tag name too, so it cannot masquerade as
      # a missing tag. Only SP and HTAB are separator whitespace after unfolding.
      raw = trim_ows(List.first(rest, ""))

      if String.downcase(trim_ows(name)) == "tag" and
           Regex.match?(~r/\A[a-zA-Z0-9.!%*_+\x60'~-]+\z/, raw), do: raw, else: {:invalid, raw}
    end
  end

  @spec address_header_parameter(binary() | nil, binary()) :: binary() | nil
  defp address_header_parameter(nil, _), do: nil

  defp address_header_parameter(value, "tag") do
    case address_tags(value) do
      [tag] when is_binary(tag) -> tag
      _ -> nil
    end
  end

  @doc "Returns the standard reason phrase for a status code."
  @spec reason_phrase(integer()) :: binary()
  def reason_phrase(100), do: "Trying"
  def reason_phrase(180), do: "Ringing"
  def reason_phrase(181), do: "Call Is Being Forwarded"
  def reason_phrase(182), do: "Queued"
  def reason_phrase(183), do: "Session Progress"
  def reason_phrase(200), do: "OK"
  def reason_phrase(202), do: "Accepted"
  def reason_phrase(300), do: "Multiple Choices"
  def reason_phrase(301), do: "Moved Permanently"
  def reason_phrase(302), do: "Moved Temporarily"
  def reason_phrase(305), do: "Use Proxy"
  def reason_phrase(380), do: "Alternative Service"
  def reason_phrase(400), do: "Bad Request"
  def reason_phrase(401), do: "Unauthorized"
  def reason_phrase(402), do: "Payment Required"
  def reason_phrase(403), do: "Forbidden"
  def reason_phrase(404), do: "Not Found"
  def reason_phrase(405), do: "Method Not Allowed"
  def reason_phrase(406), do: "Not Acceptable"
  def reason_phrase(407), do: "Proxy Authentication Required"
  def reason_phrase(408), do: "Request Timeout"
  def reason_phrase(410), do: "Gone"
  def reason_phrase(413), do: "Request Entity Too Large"
  def reason_phrase(415), do: "Unsupported Media Type"
  def reason_phrase(416), do: "Unsupported URI Scheme"
  def reason_phrase(420), do: "Bad Extension"
  def reason_phrase(421), do: "Extension Required"
  def reason_phrase(422), do: "Session Interval Too Small"
  def reason_phrase(423), do: "Interval Too Brief"
  def reason_phrase(480), do: "Temporarily Unavailable"
  def reason_phrase(481), do: "Call/Transaction Does Not Exist"
  def reason_phrase(482), do: "Loop Detected"
  def reason_phrase(483), do: "Too Many Hops"
  def reason_phrase(484), do: "Address Incomplete"
  def reason_phrase(485), do: "Ambiguous"
  def reason_phrase(486), do: "Busy Here"
  def reason_phrase(487), do: "Request Terminated"
  def reason_phrase(488), do: "Not Acceptable Here"
  def reason_phrase(491), do: "Request Pending"
  def reason_phrase(493), do: "Undecipherable"
  def reason_phrase(500), do: "Server Internal Error"
  def reason_phrase(501), do: "Not Implemented"
  def reason_phrase(502), do: "Bad Gateway"
  def reason_phrase(503), do: "Service Unavailable"
  def reason_phrase(504), do: "Server Time-out"
  def reason_phrase(505), do: "Version Not Supported"
  def reason_phrase(513), do: "Message Too Large"
  def reason_phrase(600), do: "Busy Everywhere"
  def reason_phrase(603), do: "Decline"
  def reason_phrase(604), do: "Does Not Exist Anywhere"
  def reason_phrase(606), do: "Not Acceptable"
  def reason_phrase(_), do: "Unknown"
end
