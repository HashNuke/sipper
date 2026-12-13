defmodule Sipper.Digest do
  @moduledoc """
  HTTP Digest authentication computation for SIP, following RFC 7616 and the
  SIP profile in RFC 8760.

  Parsing rejects malformed or duplicate required parameters. Computation
  supports MD5, SHA-256 and SHA-512/256, including their `-sess` forms.
  `verify/5` is a strict loopback-registrar helper: it checks the claimed
  identity, URI, challenge context, nonce count and response hash. It is not a
  general server-side authorization policy.
  """

  alias Sipper.Message

  @algorithms %{
    "md5" => "MD5",
    "md5-sess" => "MD5-sess",
    "sha-256" => "SHA-256",
    "sha-256-sess" => "SHA-256-sess",
    "sha-512-256" => "SHA-512-256",
    "sha-512-256-sess" => "SHA-512-256-sess"
  }

  @supported ["SHA-512-256", "SHA-512-256-sess", "SHA-256", "SHA-256-sess", "MD5", "MD5-sess"]

  defstruct scheme: "Digest",
            realm: nil,
            nonce: nil,
            opaque: nil,
            algorithm: "MD5",
            qop: [],
            stale: false,
            charset: nil,
            userhash: false

  @type t :: %__MODULE__{}

  @doc "Algorithms this adapter can compute, strongest first."
  @spec supported_algorithms() :: [binary()]
  def supported_algorithms, do: @supported

  @doc "Parses a challenge, returning nil for malformed or non-Digest input."
  @spec parse_challenge(binary()) :: t() | nil
  def parse_challenge(value) do
    case parse_challenge_result(value) do
      {:ok, challenge} -> challenge
      {:error, _reason} -> nil
    end
  end

  @doc "Parses a challenge, returning a bounded error for malformed input."
  @spec parse_challenge_result(binary()) :: {:ok, t()} | {:error, atom()}
  def parse_challenge_result(value) when is_binary(value) do
    value = String.trim(value)

    if digest_prefix?(value) do
      body = binary_part(value, 6, byte_size(value) - 6)

      with {:ok, params} <- parse_parameters(body),
           {:ok, realm} <- required(params, "realm"),
           {:ok, nonce} <- required(params, "nonce"),
           {:ok, qop} <- parse_qop(params["qop"]),
           {:ok, algorithm} <- parse_algorithm(params["algorithm"]) do
        {:ok,
         %__MODULE__{
           realm: realm,
           nonce: nonce,
           opaque: params["opaque"],
           algorithm: algorithm,
           qop: qop,
           stale: truthy?(params["stale"]),
           charset: params["charset"],
           userhash: truthy?(params["userhash"])
         }}
      end
    else
      {:error, :not_digest}
    end
  end

  def parse_challenge_result(_value), do: {:error, :not_digest}

  @spec digest_prefix?(binary()) :: boolean()
  defp digest_prefix?(value), do: String.downcase(String.slice(value, 0, 6)) == "digest"

  @doc "Parses every valid Digest challenge in ordered header values."
  @spec parse_challenges([binary()]) :: [t()]
  def parse_challenges(values) when is_list(values) do
    Enum.flat_map(values, fn value ->
      value
      |> split_challenge_values()
      |> Enum.flat_map(&parse_candidate/1)
    end)
  end

  @spec parse_candidate(binary()) :: [t()]
  defp parse_candidate(candidate) do
    case parse_challenge_result(candidate) do
      {:ok, challenge} -> [challenge]
      {:error, _} -> []
    end
  end

  @spec split_challenge_values(binary()) :: [binary()]
  defp split_challenge_values(value) do
    parts = Message.split_unquoted(value, ?,)
    {challenges, current} = collect(parts, [], nil)
    challenges |> finish(current) |> Enum.reverse()
  end

  @spec collect([binary()], [binary()], binary() | nil) :: {[binary()], binary() | nil}
  defp collect([], challenges, current), do: {challenges, current}

  defp collect([part | rest], challenges, current) do
    trimmed = String.trim(part)

    if digest_prefix?(trimmed) and byte_size(trimmed) > 6 do
      collect(rest, finish(challenges, current), trimmed)
    else
      current = if current, do: current <> ", " <> trimmed, else: trimmed
      collect(rest, challenges, current)
    end
  end

  @spec finish([binary()], binary() | nil) :: [binary()]
  defp finish(challenges, nil), do: challenges
  defp finish(challenges, current), do: [current | challenges]

  @spec parse_parameters(binary()) :: {:ok, map()} | {:error, atom()}
  defp parse_parameters(value) do
    value
    |> Message.split_unquoted(?,)
    |> Enum.reduce_while({:ok, %{}}, &add_parameter/2)
  end

  @spec add_parameter(binary(), {:ok, map()} | {:error, atom()}) ::
          {:cont, {:ok, map()}} | {:halt, {:error, atom()}}
  defp add_parameter(part, {:ok, params}) do
    {name, param_value} = Message.parse_parameter(part)
    name = String.downcase(name)

    if Map.has_key?(params, name) do
      {:halt, {:error, :duplicate_parameter}}
    else
      {:cont, {:ok, Map.put(params, name, param_value)}}
    end
  end

  @spec required(map(), binary()) :: {:ok, binary()} | {:error, atom()}
  defp required(params, name) do
    case params[name] do
      value when is_binary(value) and byte_size(value) > 0 -> {:ok, value}
      _ -> {:error, :missing_parameter}
    end
  end

  @spec parse_qop(binary() | nil) :: {:ok, [binary()]} | {:error, atom()}
  defp parse_qop(nil), do: {:ok, []}

  defp parse_qop(value) do
    qop = value |> String.split(",") |> Enum.map(&String.trim/1)

    if qop != [] and Enum.all?(qop, &(&1 in ["auth", "auth-int"])) do
      {:ok, qop}
    else
      {:error, :invalid_qop}
    end
  end

  @spec parse_algorithm(binary() | nil) :: {:ok, binary()}
  defp parse_algorithm(nil), do: {:ok, "MD5"}

  defp parse_algorithm(value) do
    case Map.fetch(@algorithms, String.downcase(value)) do
      {:ok, algorithm} -> {:ok, algorithm}
      :error -> {:ok, value}
    end
  end

  @spec truthy?(binary() | nil) :: boolean()
  defp truthy?(nil), do: false
  defp truthy?(value), do: String.downcase(value) == "true"

  @doc """
  Computes an Authorization/Proxy-Authorization value.

  Options: `:cnonce`, `:nc` (integer, default 1), `:qop`, `:body`,
  `:userhash`. A challenge without qop defaults to `auth` for SIP.
  """
  @spec authorization(t(), map() | [map()] | keyword(), binary(), binary(), keyword()) ::
          binary() | {:error, atom()}
  def authorization(%__MODULE__{} = challenge, credential, method, uri, opts \\ []) do
    with :ok <- validate_challenge(challenge),
         {:ok, algorithm} <- canonical_algorithm(challenge.algorithm),
         {:ok, qop} <- choose_qop(challenge.qop, opts[:qop]),
         {:ok, credential} <- credential_for(credential, challenge.realm) do
      nc = Keyword.get(opts, :nc, 1)
      cnonce = Keyword.get(opts, :cnonce, random_cnonce())
      body = Keyword.get(opts, :body, "")
      userhash = Keyword.get(opts, :userhash, challenge.userhash)

      ha1 =
        ha1(
          algorithm,
          credential.username,
          challenge.realm,
          credential.password,
          challenge.nonce,
          cnonce
        )

      ha2 = ha2(algorithm, method, uri, qop, body)
      response = response_hash(algorithm, ha1, challenge.nonce, nc, cnonce, qop, ha2)

      username =
        if userhash do
          hash_hex(algorithm, "#{credential.username}:#{challenge.realm}")
        else
          credential.username
        end

      fields = [
        {"username", username},
        {"realm", challenge.realm},
        {"uri", uri},
        {"algorithm", algorithm},
        {"nonce", challenge.nonce},
        {"nc", nc_hex(nc)},
        {"cnonce", cnonce},
        {"qop", qop},
        {"response", response}
      ]

      fields = if challenge.opaque, do: fields ++ [{"opaque", challenge.opaque}], else: fields
      fields = if userhash, do: fields ++ [{"userhash", "true"}], else: fields

      "Digest " <>
        Enum.map_join(fields, ", ", fn {name, value} ->
          name <> "=" <> format_value(name, value)
        end)
    end
  end

  @spec validate_challenge(t()) :: :ok | {:error, atom()}
  defp validate_challenge(%__MODULE__{realm: realm, nonce: nonce})
       when is_binary(realm) and byte_size(realm) > 0 and is_binary(nonce) and
              byte_size(nonce) > 0,
       do: :ok

  defp validate_challenge(_challenge), do: {:error, :invalid_challenge}

  @spec canonical_algorithm(binary() | nil) :: {:ok, binary()} | {:error, atom()}
  defp canonical_algorithm(algorithm) do
    case Map.fetch(@algorithms, String.downcase(algorithm || "MD5")) do
      {:ok, canonical} -> {:ok, canonical}
      :error -> {:error, :unsupported_algorithm}
    end
  end

  @spec choose_qop([binary()], binary() | nil) :: {:ok, binary() | nil} | {:error, atom()}
  defp choose_qop(offered, requested) do
    offered = if offered == [], do: ["auth"], else: offered

    selected =
      cond do
        requested in ["auth", "auth-int"] -> requested
        "auth" in offered -> "auth"
        "auth-int" in offered -> "auth-int"
        true -> nil
      end

    if selected in offered, do: {:ok, selected}, else: {:error, :qop_not_supported}
  end

  @spec credential_for(term(), binary()) :: {:ok, map()} | {:error, atom()}
  defp credential_for(credentials, realm) do
    case Enum.find(credential_list(credentials), &credential_matches?(&1, realm)) do
      nil -> {:error, :no_credential_for_realm}
      credential -> {:ok, credential}
    end
  end

  @spec credential_list(term()) :: [map()]
  defp credential_list(credentials) when is_map(credentials), do: [credentials]

  defp credential_list(credentials) when is_list(credentials) do
    if Keyword.keyword?(credentials) do
      [Map.new(credentials)]
    else
      Enum.map(credentials, &normalize_credential/1)
    end
  end

  defp credential_list(_credentials), do: []

  @spec credential_matches?(map(), binary()) :: boolean()
  defp credential_matches?(credential, realm) do
    Map.get(credential, :realm) in [nil, realm] and Map.get(credential, :username) != nil and
      Map.get(credential, :password) != nil
  end

  @spec normalize_credential(term()) :: map()
  defp normalize_credential(credential) when is_map(credential), do: credential
  defp normalize_credential(credential) when is_list(credential), do: Map.new(credential)
  defp normalize_credential(_), do: %{}

  @spec ha1(binary(), binary(), binary(), binary(), binary(), binary()) :: binary()
  defp ha1(algorithm, username, realm, password, nonce, cnonce) do
    base = hash_hex(algorithm, "#{username}:#{realm}:#{password}")

    if String.ends_with?(algorithm, "-sess") do
      hash_hex(algorithm, "#{base}:#{nonce}:#{cnonce}")
    else
      base
    end
  end

  @spec ha2(binary(), binary(), binary(), binary(), binary()) :: binary()
  defp ha2(algorithm, method, uri, "auth-int", body) do
    hash_hex(algorithm, "#{method}:#{uri}:#{hash_hex(algorithm, body)}")
  end

  defp ha2(algorithm, method, uri, _qop, _body), do: hash_hex(algorithm, "#{method}:#{uri}")

  @spec response_hash(
          binary(),
          binary(),
          binary(),
          non_neg_integer(),
          binary(),
          binary() | nil,
          binary()
        ) :: binary()
  defp response_hash(algorithm, ha1, nonce, nc, cnonce, qop, ha2) do
    hash_hex(algorithm, "#{ha1}:#{nonce}:#{nc_hex(nc)}:#{cnonce}:#{qop}:#{ha2}")
  end

  @doc "Allocates the next nonce count, bounded by the RFC 7616 32-bit field."
  @spec next_nonce_count(non_neg_integer()) ::
          {:ok, pos_integer()} | {:error, :nonce_count_exhausted}
  def next_nonce_count(current) when current < 0xFFFFFFFF, do: {:ok, current + 1}
  def next_nonce_count(_current), do: {:error, :nonce_count_exhausted}

  @doc "Hashes bytes with a supported Digest algorithm."
  @spec hash_hex(binary(), binary()) :: binary()
  def hash_hex(algorithm, data) do
    algorithm
    |> hash_name()
    |> :crypto.hash(data)
    |> Base.encode16(case: :lower)
  end

  @spec hash_name(binary()) :: atom()
  defp hash_name("MD5"), do: :md5
  defp hash_name("MD5-sess"), do: :md5
  defp hash_name("SHA-256"), do: :sha256
  defp hash_name("SHA-256-sess"), do: :sha256
  defp hash_name("SHA-512-256"), do: :sha512_256
  defp hash_name("SHA-512-256-sess"), do: :sha512_256

  @spec nc_hex(non_neg_integer()) :: binary()
  defp nc_hex(nc),
    do: nc |> Integer.to_string(16) |> String.pad_leading(8, "0") |> String.downcase()

  @doc "Parses an Authorization/Proxy-Authorization header value."
  @spec parse_authorization(binary()) :: map() | nil
  def parse_authorization(header) when is_binary(header) do
    case parse_authorization_result(header) do
      {:ok, params} -> params
      {:error, _} -> nil
    end
  end

  @doc "Strictly parses authorization parameters, rejecting duplicates."
  @spec parse_authorization_result(binary()) :: {:ok, map()} | {:error, atom()}
  def parse_authorization_result(header) when is_binary(header) do
    header = String.trim(header)

    if String.starts_with?(String.downcase(header), "digest ") do
      header
      |> binary_part(7, byte_size(header) - 7)
      |> parse_parameters()
    else
      {:error, :not_digest}
    end
  end

  def parse_authorization_result(_header), do: {:error, :not_digest}

  @doc """
  Strictly verifies an Authorization value.

  Pass the expected challenge in `opts[:challenge]` when validating a
  registrar response. Without it, the challenge is reconstructed from the
  header and the identity and URI checks still apply.
  """
  @spec verify(binary(), map(), binary(), binary(), keyword()) :: boolean()
  def verify(header, credential, method, uri, opts \\ []) do
    expected = opts[:challenge]

    with {:ok, params} <- parse_authorization_result(header),
         :ok <- required(params, "username") |> required_ok(),
         :ok <- required(params, "realm") |> required_ok(),
         :ok <- required(params, "nonce") |> required_ok(),
         :ok <- required(params, "uri") |> required_ok(),
         :ok <- required(params, "response") |> required_ok(),
         :ok <- validate_nc(params["nc"]),
         :ok <- validate_cnonce(params),
         :ok <- validate_expected_context(params, expected),
         :ok <- validate_uri(params, uri),
         :ok <- validate_identity(params, credential, expected),
         {:ok, challenge} <- challenge_for_verification(params, expected),
         {:ok, qop} <- choose_qop(challenge.qop, params["qop"]),
         {:ok, _} <- canonical_algorithm(challenge.algorithm) do
      expected_header =
        authorization(challenge, credential, method, params["uri"],
          cnonce: params["cnonce"],
          nc: parse_nc(params["nc"]),
          qop: qop,
          body: opts[:body] || "",
          userhash: params["userhash"] == "true"
        )

      case parse_authorization_result(expected_header) do
        {:ok, expected_params} -> secure_equal?(expected_params["response"], params["response"])
        _ -> false
      end
    else
      _ -> false
    end
  end

  @spec required_ok({:ok, binary()} | {:error, atom()}) :: :ok | {:error, atom()}
  defp required_ok({:ok, _value}), do: :ok
  defp required_ok({:error, reason}), do: {:error, reason}

  @spec validate_nc(binary() | nil) :: :ok | {:error, atom()}
  defp validate_nc(nil), do: {:error, :missing_nc}

  defp validate_nc(value) do
    if String.match?(value, ~r/^[0-9a-fA-F]{8}$/) do
      :ok
    else
      {:error, :invalid_nc}
    end
  end

  @spec validate_cnonce(map()) :: :ok | {:error, atom()}
  defp validate_cnonce(%{"qop" => qop, "cnonce" => cnonce})
       when qop in ["auth", "auth-int"] and is_binary(cnonce) and byte_size(cnonce) > 0,
       do: :ok

  defp validate_cnonce(_params), do: {:error, :invalid_cnonce}

  @spec validate_expected_context(map(), t() | nil) :: :ok | {:error, atom()}
  defp validate_expected_context(_params, nil), do: :ok

  defp validate_expected_context(params, %__MODULE__{} = expected) do
    cond do
      params["realm"] != expected.realm ->
        {:error, :wrong_realm}

      params["nonce"] != expected.nonce ->
        {:error, :wrong_nonce}

      params["opaque"] != expected.opaque ->
        {:error, :wrong_opaque}

      canonical_algorithm(params["algorithm"] || "MD5") != {:ok, expected.algorithm} ->
        {:error, :wrong_algorithm}

      params["userhash"] == "true" != expected.userhash ->
        {:error, :wrong_userhash}

      true ->
        :ok
    end
  end

  @spec validate_uri(map(), binary()) :: :ok | {:error, atom()}
  defp validate_uri(%{"uri" => actual}, expected),
    do: if(actual == expected, do: :ok, else: {:error, :wrong_uri})

  @spec validate_identity(map(), map(), t() | nil) :: :ok | {:error, atom()}
  defp validate_identity(params, credential, expected) do
    credential = normalize_credential(credential)
    algorithm = params["algorithm"] || "MD5"
    userhash = params["userhash"] == "true" or (expected && expected.userhash)

    expected_username =
      if userhash do
        case canonical_algorithm(algorithm) do
          {:ok, canonical} -> hash_hex(canonical, "#{credential.username}:#{params["realm"]}")
          _ -> ""
        end
      else
        credential.username
      end

    if params["username"] == expected_username,
      do: :ok,
      else: {:error, :wrong_username}
  end

  @spec challenge_for_verification(map(), t() | nil) :: {:ok, t()}
  defp challenge_for_verification(_params, %__MODULE__{} = expected), do: {:ok, expected}

  defp challenge_for_verification(params, nil) do
    {:ok,
     %__MODULE__{
       realm: params["realm"],
       nonce: params["nonce"],
       opaque: params["opaque"],
       algorithm: params["algorithm"] || "MD5",
       qop: if(params["qop"], do: [params["qop"]], else: ["auth"]),
       userhash: params["userhash"] == "true"
     }}
  end

  @spec parse_nc(binary() | nil) :: non_neg_integer()
  defp parse_nc(nil), do: 1

  defp parse_nc(value) do
    case Integer.parse(value, 16) do
      {nc, ""} -> nc
      _ -> 1
    end
  end

  @spec format_value(binary(), binary()) :: binary()
  defp format_value(name, value) when name in ["nc", "qop", "algorithm", "userhash"], do: value

  defp format_value(_name, value) do
    escaped = value |> String.replace("\\", "\\\\") |> String.replace("\"", "\\\"")
    "\"" <> escaped <> "\""
  end

  @spec random_cnonce() :: binary()
  defp random_cnonce, do: :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)

  @spec secure_equal?(binary(), binary()) :: boolean()
  defp secure_equal?(left, right) when is_binary(left) and is_binary(right) do
    byte_size(left) == byte_size(right) and :crypto.hash_equals(left, right)
  end

  defp secure_equal?(_left, _right), do: false
end
