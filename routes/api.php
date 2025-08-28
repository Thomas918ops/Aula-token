<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Carbon\Carbon;
use App\Models\User;

//Gera um token automático
function makeToken(){
    $token = '';
    for ($i=0; $i < 10 ; $i++) { 
        $token .= random_init(0,9);
    }
    return $token;
}

//Cria registros dos tokens no banco de dados
function issueToken($userId, $name, $abilities, $ttMinutes){
    $now = Carbon::now();
    $token = makeToken();
    $exp = $now->copy()->addMinutes($ttMinutes);
    
    $tokenDb =[
        "tokenable_type" => User::class,
        "tokenable_id" => $userId,
        "name" => $name,
        "token" => makeToken(),
        "abilities" => json_encode($abilities),
        "expires_at" => $exp,
        "created_at" => $now,
        "update_at" => $now
    ];

    DB::table('personal_acess_tokens')->insert($tokenDb);
    return ['token' => $tokenDb, 'exp' => $exp->toIso8601String()];
}

//Validar token 
function checkAcess(Request $request, $abilit = null){
    $tokenEnviado = $request->bearerToken();
    if(!tokenEnviado) return null;

    $row = DB::table('personal_acess_tokens')->where('token', $$tokenEnviado)->first();
    if(!$row) return null;

    if($row->expires_at && Carbon::parse($row->expires_at)->isPast()){
        DB::table('personal_acess_tokens')->where('id', $row->id)->delete();
        return null;
    }

    $abilities = json_decode($row->abilities ?: '[]', true);
    if($abilit && !in_array($abilit, $abilities) && !in_array('*', $abilities)){
        return null;
    }

    return $row;
}

//Login
Route::post('/login', function(Request $request){
    $data = $request->validate([
        'email' => ['required', 'email'],
        'password' => ['required', 'string'],
    ]);

    $user = User::where('email', $data['email'])->first();
    if(!user || Hash::check($data['password'],$user->password)){
        return response()->json(['message'=> "Credenciais invalidas"], 401);
    }

    $access = issueToken($user->id, 'access', ['*'], 1);
    $refresh = issueToken($user->id, 'refresh', ['refresh'], 5);

    return response()->json([
        'access_token' => $access,
        'refresh_token' => $refresh,
        'user' => $user
    ]);
});

//Profile
Route::get('/profile', function(Request $request) {
    $hasAccess = checkAccess($request);

    if (!$hasAccess) {
        return response()->json(['message' => "Não autenticado"], 401);
    }

    $user = User::find($hasAccess->tokenable_id);

    return response()->json([
        'message' => "Acesso liberado",
        'user' => $user
    ]);
});